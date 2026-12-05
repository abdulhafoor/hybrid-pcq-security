#!/usr/bin/env python3

import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_ROOT = PROJECT_ROOT / "evidence"


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path):
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def read_text(path: Path):
    try:
        return path.read_text(errors="replace")
    except Exception:
        return ""


def first_match(pattern, text, default=""):
    m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
    return m.group(1).strip() if m else default


def detect_alerts(text):
    alerts = []

    patterns = [
        r"SSL alert number:\s*([0-9]+)",
        r"fatal alert[: ]+([A-Za-z0-9_-]+)",
        r"TLS alert[: ]+([A-Za-z0-9_-]+)",
    ]

    for pattern in patterns:
        for match in re.findall(pattern, text, re.IGNORECASE):
            if match not in alerts:
                alerts.append(match)

    return alerts


def count_pcap_packets(path: Path):
    if not path.exists() or path.stat().st_size <= 24:
        return 0

    try:
        result = subprocess.run(
            ["tcpdump", "-nn", "-r", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

        if result.returncode not in (0, 1):
            return 0

        return sum(
            1
            for line in result.stdout.splitlines()
            if line.strip()
        )
    except Exception:
        return 0


def collect(run_id: str):
    run_dir = EVIDENCE_ROOT / run_id

    if not run_dir.exists():
        raise SystemExit(f"[!] Evidence directory not found: {run_dir}")

    result_path = run_dir / "result.json"
    config_path = run_dir / "config.json"
    handshake_path = run_dir / "handshake.txt"
    server_log_path = run_dir / "server.log"
    tcpdump_log_path = run_dir / "tcpdump.log"
    pcap_path = run_dir / "traffic.pcap"

    result = load_json(result_path)
    config = load_json(config_path)

    handshake = read_text(handshake_path)
    server_log = read_text(server_log_path)
    tcpdump_log = read_text(tcpdump_log_path)

    combined_tls_text = "\n".join([
        handshake,
        server_log
    ])

    mode = result.get("mode") or config.get("mode") or "unknown"
    requested_group = (
        result.get("requested_key_exchange")
        or config.get("key_exchange")
        or ""
    )

    negotiated_group = result.get("negotiated_group", "")

    if not negotiated_group:
        negotiated_group = first_match(
            r"Negotiated TLS1\.3 group:\s*([^\r\n]+)",
            combined_tls_text
        )

    peer_temp_key = result.get("peer_temp_key", "")

    if not peer_temp_key:
        peer_temp_key = first_match(
            r"Peer Temp Key:\s*([^\r\n]+)",
            handshake
        )

    protocol = result.get("protocol", "")
    if not protocol:
        protocol = first_match(
            r"Protocol:\s*([^\r\n]+)",
            handshake
        )

    cipher = result.get("cipher_suite", "")
    if not cipher:
        cipher = first_match(
            r"Cipher is\s+([^\r\n]+)",
            handshake
        )

    verify_return_code = first_match(
        r"Verify return code:\s*([^\r\n]+)",
        handshake
    )

    certificate_validation = result.get("certificate_validation", "")
    if not certificate_validation:
        certificate_validation = (
            "PASS"
            if verify_return_code.lower().startswith("0 (ok)")
            else "UNKNOWN"
        )

    handshake_status = result.get("handshake", "")

    if not handshake_status:
        handshake_status = (
            "SUCCESS"
            if re.search(
                r"(SSL-Session:|New,\s*TLSv1\.3|Protocol:\s*TLSv1\.3)",
                handshake,
                re.IGNORECASE
            )
            else "UNKNOWN"
        )

    alerts = detect_alerts(combined_tls_text)

    pcap_exists = pcap_path.exists()
    pcap_size = pcap_path.stat().st_size if pcap_exists else 0
    pcap_packets = count_pcap_packets(pcap_path)

    files = {}

    for path in sorted(run_dir.iterdir()):
        if not path.is_file():
            continue

        try:
            size = path.stat().st_size
            files[path.name] = {
                "size_bytes": size,
                "sha256": sha256_file(path)
            }
        except Exception:
            continue

    evidence = {
        "experiment_id": run_id,
        "collected_at_utc": utc_now(),

        "configuration": {
            "mode": mode,
            "requested_key_exchange": requested_group
        },

        "tls": {
            "protocol": protocol,
            "negotiated_group": negotiated_group,
            "peer_temp_key": peer_temp_key,
            "cipher_suite": cipher,
            "handshake": handshake_status
        },

        "validation": {
            "certificate_validation": certificate_validation,
            "verify_return_code": verify_return_code
        },

        "attack": {
            "type": result.get("attack", "NONE"),
            "state": "BASELINE" if result.get("attack", "NONE") == "NONE" else "ATTACK"
        },

        "pcap": {
            "exists": pcap_exists,
            "size_bytes": pcap_size,
            "packet_count": pcap_packets
        },

        "alerts": alerts,

        "source_result": {
            "status": result.get("status", ""),
            "raw_result": result
        },

        "files": files
    }

    normalized_path = run_dir / "normalized_evidence.json"
    normalized_path.write_text(
        json.dumps(evidence, indent=2) + "\n"
    )

    summary = []
    summary.append(f"Experiment ID       : {run_id}")
    summary.append(f"Collected UTC       : {evidence['collected_at_utc']}")
    summary.append(f"Mode                : {mode}")
    summary.append(f"Requested Group     : {requested_group}")
    summary.append(f"Negotiated Group    : {negotiated_group}")
    summary.append(f"Peer Temp Key       : {peer_temp_key}")
    summary.append(f"Protocol            : {protocol}")
    summary.append(f"Cipher Suite        : {cipher}")
    summary.append(f"Certificate         : {certificate_validation}")
    summary.append(f"Handshake           : {handshake_status}")
    summary.append(f"Attack              : {evidence['attack']['type']}")
    summary.append(f"PCAP Exists         : {pcap_exists}")
    summary.append(f"PCAP Size           : {pcap_size} bytes")
    summary.append(f"PCAP Packets        : {pcap_packets}")
    summary.append(
        "TLS Alerts          : "
        + (", ".join(alerts) if alerts else "NONE DETECTED")
    )

    (run_dir / "evidence_summary.txt").write_text(
        "\n".join(summary) + "\n"
    )

    # Update master evidence index
    index_path = EVIDENCE_ROOT / "index.json"

    if index_path.exists():
        index = load_json(index_path)
    else:
        index = {
            "project": "Hybrid-PQC Security Framework",
            "updated_at_utc": "",
            "runs": []
        }

    index["runs"] = [
        item for item in index.get("runs", [])
        if item.get("experiment_id") != run_id
    ]

    index["runs"].append({
        "experiment_id": run_id,
        "mode": mode,
        "requested_key_exchange": requested_group,
        "negotiated_group": negotiated_group,
        "protocol": protocol,
        "cipher_suite": cipher,
        "certificate_validation": certificate_validation,
        "handshake": handshake_status,
        "attack": evidence["attack"]["type"],
        "pcap_size_bytes": pcap_size,
        "pcap_packet_count": pcap_packets,
        "alerts": alerts,
        "status": result.get("status", "")
    })

    index["runs"] = sorted(
        index["runs"],
        key=lambda x: x.get("experiment_id", "")
    )
    index["updated_at_utc"] = utc_now()

    index_path.write_text(
        json.dumps(index, indent=2) + "\n"
    )

    print("=" * 55)
    print(" Phase 3 Evidence Collection")
    print("=" * 55)
    print(f"Run ID              : {run_id}")
    print(f"Mode                : {mode}")
    print(f"Requested Group     : {requested_group}")
    print(f"Negotiated Group    : {negotiated_group}")
    print(f"Protocol            : {protocol}")
    print(f"Cipher              : {cipher}")
    print(f"Certificate         : {certificate_validation}")
    print(f"Handshake           : {handshake_status}")
    print(f"TLS Alerts          : {', '.join(alerts) if alerts else 'NONE'}")
    print(f"PCAP                : {pcap_size} bytes / {pcap_packets} packets")
    print()
    print(f"[+] Created: {normalized_path}")
    print(f"[+] Created: {run_dir / 'evidence_summary.txt'}")
    print(f"[+] Updated: {index_path}")
    print("=" * 55)


def main():
    parser = argparse.ArgumentParser(
        description="Normalize Hybrid-PQC experiment evidence."
    )
    parser.add_argument(
        "run_id",
        help="Experiment ID such as RUN-0007"
    )
    args = parser.parse_args()

    collect(args.run_id)


if __name__ == "__main__":
    main()
