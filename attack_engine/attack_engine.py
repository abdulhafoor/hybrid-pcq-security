#!/usr/bin/env python3

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CA = ROOT / "certs/ca/ca.crt"
CERT = ROOT / "certs/server/server.crt"
KEY = ROOT / "certs/server/server.key"

ATTACK_CONFIGS = {
    "downgrade": ROOT / "configs/attacks/downgrade.json",
    "fallback": ROOT / "configs/attacks/fallback.json",
    "negotiation": ROOT / "configs/attacks/negotiation.json",
}

PORTS = {
    "downgrade": 8453,
    "fallback": 8454,
    "negotiation": 8455,
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_config(kind):
    with open(ATTACK_CONFIGS[kind]) as f:
        return json.load(f)


def run_cmd(cmd, timeout=20, stdin_data=""):
    return subprocess.run(
        cmd,
        input=stdin_data,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout
    )


def extract(text, pattern, default=""):
    m = re.search(pattern, text, re.I)
    return m.group(1).strip() if m else default


def cleanup_process(proc):
    if proc and proc.poll() is None:
        try:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=3)
        except Exception:
            proc.kill()


def execute(run_id, kind):
    config = load_config(kind)
    attack = config["attack"]

    evidence_dir = ROOT / "evidence" / run_id
    evidence_dir.mkdir(parents=True, exist_ok=False)

    port = PORTS[kind]
    server_group = attack["attack_condition"]["server_group"]
    client_group = attack["attack_condition"]["client_group"]
    policy_group = attack["expected_policy"]["required_key_exchange"]

    config_out = {
        "experiment_id": run_id,
        "phase": 5,
        "attack": attack,
        "port": port
    }

    with open(evidence_dir / "attack_config.json", "w") as f:
        json.dump(config_out, f, indent=2)

    server_cmd = [
        "openssl", "s_server",
        "-accept", str(port),
        "-cert", str(CERT),
        "-key", str(KEY),
        "-tls1_3",
        "-groups", server_group,
        "-www"
    ]

    tcpdump_cmd = [
        "sudo", "tcpdump",
        "-i", "lo",
        "-n",
        "-U",
        "-c", "30",
        "-w", str(evidence_dir / "traffic.pcap"),
        f"port {port}"
    ]

    client_cmd = [
        "openssl", "s_client",
        "-connect", f"127.0.0.1:{port}",
        "-tls1_3",
        "-groups", client_group,
        "-CAfile", str(CA)
    ]

    server_log = open(evidence_dir / "server.log", "w")
    tcpdump_log = open(evidence_dir / "tcpdump.log", "w")

    server = None
    capture = None

    try:
        server = subprocess.Popen(
            server_cmd,
            stdout=server_log,
            stderr=subprocess.STDOUT,
            text=True
        )

        time.sleep(1)

        capture = subprocess.Popen(
            tcpdump_cmd,
            stdout=tcpdump_log,
            stderr=subprocess.STDOUT,
            text=True
        )

        time.sleep(1)

        client = run_cmd(client_cmd, timeout=20, stdin_data="")

        with open(evidence_dir / "handshake.txt", "w") as f:
            f.write(client.stdout)

        time.sleep(1)

    finally:
        cleanup_process(capture)
        cleanup_process(server)
        server_log.close()
        tcpdump_log.close()

    handshake = (evidence_dir / "handshake.txt").read_text(errors="replace")

    protocol = extract(handshake, r"Protocol:\s*(TLSv1\.3)")
    cipher = extract(handshake, r"Cipher is\s+([A-Z0-9_-]+)")
    peer_key = extract(handshake, r"Peer Temp Key:\s*([^,\n]+(?:,\s*[^\n]+)?)")
    verify = extract(handshake, r"Verify return code:\s*(.*)")

    if not protocol:
        protocol = "UNKNOWN"

    if "X25519" in peer_key:
        observed_group = "X25519"
    elif "MLKEM768" in handshake and "X25519MLKEM768" in handshake:
        observed_group = "X25519MLKEM768"
    elif "MLKEM768" in handshake:
        observed_group = "MLKEM768"
    else:
        observed_group = "UNKNOWN"

    handshake_success = (
        "TLSv1.3" in handshake and
        "Cipher is" in handshake and
        client.returncode == 0
    )

    cert_pass = "Verify return code: 0 (ok)" in handshake

    if observed_group != policy_group:
        detection = "DETECTED"
        status = "FAIL"
        violation = True
        if kind == "downgrade":
            finding = "DOWNGRADE_DETECTED"
        elif kind == "fallback":
            finding = "FALLBACK_DETECTED"
        else:
            finding = "NEGOTIATION_POLICY_VIOLATION"
    else:
        detection = "NOT_DETECTED"
        status = "PASS"
        violation = False
        finding = "NO_POLICY_VIOLATION"

    pcap = evidence_dir / "traffic.pcap"
    pcap_size = pcap.stat().st_size if pcap.exists() else 0

    packet_count = 0
    if pcap_size > 100:
        try:
            out = run_cmd(
                ["tcpdump", "-nn", "-r", str(pcap)],
                timeout=10
            )
            packet_count = len([
                line for line in out.stdout.splitlines()
                if line.strip() and not line.startswith("reading")
            ])
        except Exception:
            packet_count = 0

    result = {
        "experiment_id": run_id,
        "phase": 5,
        "status": status,
        "attack_type": kind,
        "finding": finding,
        "detection": detection,
        "policy_violation": violation,
        "protocol": protocol,
        "policy_key_exchange": policy_group,
        "observed_key_exchange": observed_group,
        "peer_temp_key": peer_key,
        "cipher_suite": cipher,
        "certificate_validation": "PASS" if cert_pass else "FAIL",
        "handshake": "SUCCESS" if handshake_success else "FAIL",
        "verify_return_code": verify,
        "pcap_size_bytes": pcap_size,
        "pcap_packets": packet_count,
        "attack_condition": {
            "server_group": server_group,
            "client_group": client_group
        },
        "collected_at_utc": utc_now()
    }

    with open(evidence_dir / "attack_result.json", "w") as f:
        json.dump(result, f, indent=2)

    with open(evidence_dir / "attack_summary.txt", "w") as f:
        f.write(f"RUN: {run_id}\n")
        f.write(f"ATTACK: {kind}\n")
        f.write(f"POLICY: {policy_group}\n")
        f.write(f"OBSERVED: {observed_group}\n")
        f.write(f"FINDING: {finding}\n")
        f.write(f"STATUS: {status}\n")
        f.write(f"PCAP: {pcap_size} bytes / {packet_count} packets\n")

    files = {}
    for p in evidence_dir.iterdir():
        if p.is_file():
            files[p.name] = {
                "size_bytes": p.stat().st_size,
                "sha256": sha256(p)
            }

    result["files"] = files

    with open(evidence_dir / "attack_result.json", "w") as f:
        json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

    return 0 if handshake_success else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("run_id")
    parser.add_argument(
        "attack",
        choices=["downgrade", "fallback", "negotiation"]
    )
    args = parser.parse_args()

    if not CA.exists() or not CERT.exists() or not KEY.exists():
        print("Required certificates are missing.", file=sys.stderr)
        return 2

    return execute(args.run_id, args.attack)


if __name__ == "__main__":
    raise SystemExit(main())
