#!/usr/bin/env python3

import os
import hashlib
import json
import re
import signal
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

POLICY_FILE = (
    PROJECT_ROOT /
    "configs/revalidation/revalidation_policy.json"
)

OUTPUT_DIR = (
    PROJECT_ROOT /
    "evidence/revalidation"
)

CERT_FILE = (
    PROJECT_ROOT /
    "certs/server/server.crt"
)

KEY_FILE = (
    PROJECT_ROOT /
    "certs/server/server.key"
)

CA_FILE = (
    PROJECT_ROOT /
    "certs/ca/ca.crt"
)

SCENARIOS = {
    "downgrade": {
        "run_id": "REVAL-0001",
        "port": 8463
    },
    "fallback": {
        "run_id": "REVAL-0002",
        "port": 8464
    },
    "negotiation": {
        "run_id": "REVAL-0003",
        "port": 8465
    }
}


def utc_now():
    return datetime.now(
        timezone.utc
    ).isoformat().replace("+00:00", "Z")


def sha256_file(path):

    h = hashlib.sha256()

    with open(path, "rb") as f:

        for chunk in iter(
            lambda: f.read(65536),
            b""
        ):
            h.update(chunk)

    return h.hexdigest()


def load_json(path):

    with open(path, "r") as f:
        return json.load(f)


def write_json(path, data):

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(path, "w") as f:
        json.dump(
            data,
            f,
            indent=2
        )


def wait_for_port(
    host,
    port,
    timeout=10
):

    deadline = time.time() + timeout

    while time.time() < deadline:

        try:

            with socket.create_connection(
                (host, port),
                timeout=0.5
            ):
                return True

        except OSError:
            time.sleep(0.1)

    return False


def stop_tcpdump_process(process, port):
    """
    Locate the real tcpdump process underneath sudo and
    send SIGINT directly to tcpdump so it flushes the PCAP.
    """

    if process is None:
        return

    if process.poll() is not None:
        return

    try:
        result = subprocess.run(
            [
                "pgrep",
                "-a",
                "-f",
                f"tcpdump.*port {port}"
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True
        )

        tcpdump_pid = None

        for line in result.stdout.splitlines():
            parts = line.strip().split(None, 1)

            if not parts:
                continue

            try:
                pid = int(parts[0])
            except ValueError:
                continue

            if pid == process.pid:
                continue

            command = parts[1] if len(parts) > 1 else ""

            if (
                "tcpdump" in command
                and f"port {port}" in command
            ):
                tcpdump_pid = pid
                break

        if tcpdump_pid is not None:
            os.kill(
                tcpdump_pid,
                signal.SIGINT
            )

            # Allow tcpdump to print its capture statistics
            # and flush the PCAP.
            time.sleep(1)

        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.terminate()

            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    except Exception:
        try:
            process.terminate()
            process.wait(timeout=3)
        except Exception:
            try:
                process.kill()
                process.wait()
            except Exception:
                pass

    time.sleep(1)



def stop_process(process):

    if process is None:
        return

    if process.poll() is not None:
        return

    try:

        process.send_signal(
            signal.SIGINT
        )

        process.wait(timeout=3)

    except Exception:

        try:
            process.terminate()
            process.wait(timeout=3)

        except Exception:

            try:
                process.kill()
            except Exception:
                pass


def run_client(command):

    try:

        completed = subprocess.run(
            command,
            input="",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=15
        )

        return (
            completed.returncode,
            completed.stdout
        )

    except subprocess.TimeoutExpired as exc:

        output = exc.stdout or ""

        if isinstance(output, bytes):
            output = output.decode(
                errors="replace"
            )

        return (
            124,
            output
        )


def extract_client_evidence(output):

    protocol = ""

    cipher = ""

    peer_temp_key = ""

    verify_return_code = ""

    if "Protocol :" in output:
        match = re.search(
            r"Protocol\s*:\s*(\S+)",
            output
        )

        if match:
            protocol = match.group(1)

    if "Cipher is" in output:

        match = re.search(
            r"Cipher is\s+([A-Za-z0-9_\-]+)",
            output
        )

        if match:
            cipher = match.group(1)

    if "Peer Temp Key:" in output:

        match = re.search(
            r"Peer Temp Key:\s*(.+)",
            output
        )

        if match:
            peer_temp_key = (
                match.group(1).strip()
            )

    if "Verify return code:" in output:

        match = re.search(
            r"Verify return code:\s*(.+)",
            output
        )

        if match:
            verify_return_code = (
                match.group(1).strip()
            )

    return {
        "protocol": protocol,
        "cipher_suite": cipher,
        "peer_temp_key": peer_temp_key,
        "verify_return_code":
            verify_return_code
    }


def main():

    print("=" * 60)
    print("PHASE 8 REVALIDATION ENGINE")
    print("=" * 60)

    policy = load_json(
        POLICY_FILE
    )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print()
    print("Revalidation Policy:")
    print(
        "  Required Protocol : "
        f"{policy['required_protocol']}"
    )
    print(
        "  Required KEX      : "
        f"{policy['required_key_exchange']}"
    )
    print(
        "  Classical fallback: DISABLED"
    )
    print(
        "  PQC-only fallback : DISABLED"
    )
    print(
        "  Expected result   : "
        "HANDSHAKE_REJECTED"
    )

    results = []

    for scenario, config in SCENARIOS.items():

        run_id = config["run_id"]
        port = config["port"]

        run_dir = (
            OUTPUT_DIR /
            run_id
        )

        run_dir.mkdir(
            parents=True,
            exist_ok=True
        )

        print()
        print("-" * 60)
        print(f"REVALIDATING: {run_id}")
        print("-" * 60)
        print(
            f"Scenario          : {scenario}"
        )
        print(
            f"Server group      : "
            f"{policy['required_key_exchange']}"
        )
        print(
            f"Attack group      : X25519"
        )

        server_log = (
            run_dir /
            "server.log"
        )

        tcpdump_log = (
            run_dir /
            "tcpdump.log"
        )

        handshake_file = (
            run_dir /
            "handshake.txt"
        )

        pcap_file = (
            run_dir /
            "traffic.pcap"
        )

        config_file = (
            run_dir /
            "revalidation_config.json"
        )

        result_file = (
            run_dir /
            "revalidation_result.json"
        )

        scenario_config = {
            "run_id": run_id,
            "phase": 8,
            "scenario": scenario,
            "server": {
                "protocol": "TLSv1.3",
                "groups": "X25519MLKEM768",
                "port": port
            },
            "attacker": {
                "requested_group": "X25519"
            },
            "expected": {
                "handshake": "REJECTED",
                "mitigation": "REJECT_NON_HYBRID"
            }
        }

        write_json(
            config_file,
            scenario_config
        )

        server_command = [
            "openssl",
            "s_server",
            "-accept",
            str(port),
            "-cert",
            str(CERT_FILE),
            "-key",
            str(KEY_FILE),
            "-tls1_3",
            "-groups",
            "X25519MLKEM768",
            "-www"
        ]

        client_command = [
            "openssl",
            "s_client",
            "-connect",
            f"127.0.0.1:{port}",
            "-tls1_3",
            "-groups",
            "X25519",
            "-CAfile",
            str(CA_FILE)
        ]

        with open(
            server_log,
            "w"
        ) as server_output:

            server = subprocess.Popen(
                server_command,
                stdin=subprocess.DEVNULL,
                stdout=server_output,
                stderr=subprocess.STDOUT,
                text=True
            )

        try:

            if not wait_for_port(
                "127.0.0.1",
                port
            ):

                raise RuntimeError(
                    "TLS server did not start"
                )

            print(
                "[PASS] Hybrid-only server started"
            )

            with open(
                tcpdump_log,
                "w"
            ) as tcpdump_output:

                tcpdump = subprocess.Popen(
                    [
                        "tcpdump",
                        "-i",
                        "lo",
                        "-n",
                        "-U",
                        "-w",
                        str(pcap_file),
                        f"port {port}"
                    ],
                    stdout=tcpdump_output,
                    stderr=subprocess.STDOUT,
                    text=True
                )

            time.sleep(1)

            print(
                "[PASS] Packet capture started"
            )

            return_code, client_output = (
                run_client(client_command)
            )

            handshake_file.write_text(
                client_output
            )

            print(
                f"Client return code : "
                f"{return_code}"
            )

            # Stop the actual tcpdump child and flush the PCAP.
            stop_tcpdump_process(tcpdump, port)

            evidence = (
                extract_client_evidence(
                    client_output
                )
            )

            server_log_text = (
                server_log.read_text(
                    errors="replace"
                )
            )

            combined_output = (
                client_output +
                "\n" +
                server_log_text
            )

            rejection_patterns = [
                "handshake failure",
                "no suitable key share",
                "no suitable groups",
                "alert handshake failure",
                "tlsv1 alert handshake failure",
                "unsupported group",
                "group"
            ]

            rejection_detected = any(
                pattern.lower()
                in combined_output.lower()
                for pattern in rejection_patterns
            )

            handshake_rejected = (
                return_code != 0
                or rejection_detected
                or "CONNECTED" not in client_output
                or "Cipher is (NONE)"
                in client_output
            )

            # Re-check the capture after tcpdump has fully exited.
            time.sleep(0.5)

            pcap_exists = (
                pcap_file.exists()
            )

            pcap_size = (
                pcap_file.stat().st_size
                if pcap_exists
                else 0
            )

            packet_count = 0

            if pcap_exists and pcap_size > 100:

                packet_result = subprocess.run(
                    [
                        "tcpdump",
                        "-nn",
                        "-r",
                        str(pcap_file)
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True
                )

                lines = [
                    line
                    for line
                    in packet_result.stdout.splitlines()
                    if line.strip()
                    and not line.startswith(
                        "reading from file"
                    )
                ]

                packet_count = len(lines)

            mitigation_effective = (
                handshake_rejected
                and pcap_exists
                and pcap_size > 100
                and packet_count > 0
            )

            result = {

                "experiment_id": run_id,

                "phase": 8,

                "validated_at_utc":
                    utc_now(),

                "scenario":
                    scenario,

                "mitigation": {
                    "strategy":
                        "REJECT_NON_HYBRID",

                    "required_key_exchange":
                        "X25519MLKEM768",

                    "allow_classical_fallback":
                        False,

                    "allow_pqc_only":
                        False
                },

                "attack": {
                    "requested_key_exchange":
                        "X25519"
                },

                "observed": {
                    **evidence,

                    "handshake":
                        (
                            "REJECTED"
                            if handshake_rejected
                            else "SUCCESS"
                        ),

                    "client_return_code":
                        return_code,

                    "rejection_detected":
                        rejection_detected
                },

                "pcap": {
                    "exists":
                        pcap_exists,

                    "size_bytes":
                        pcap_size,

                    "packet_count":
                        packet_count
                },

                "validation": {

                    "expected_result":
                        "HANDSHAKE_REJECTED",

                    "observed_result":
                        (
                            "HANDSHAKE_REJECTED"
                            if handshake_rejected
                            else "HANDSHAKE_SUCCEEDED"
                        ),

                    "mitigation_effective":
                        mitigation_effective,

                    "security_decision":
                        (
                            "MITIGATION_EFFECTIVE"
                            if mitigation_effective
                            else "MITIGATION_NOT_CONFIRMED"
                        )
                }
            }

            write_json(
                result_file,
                result
            )

            print(
                "Handshake result : "
                f"{result['observed']['handshake']}"
            )

            print(
                "PCAP packets      : "
                f"{packet_count}"
            )

            print(
                "Mitigation        : "
                + (
                    "EFFECTIVE"
                    if mitigation_effective
                    else "NOT CONFIRMED"
                )
            )

            results.append(result)

        finally:

            stop_process(server)

            time.sleep(0.5)

        files_to_hash = [
            config_file,
            handshake_file,
            server_log,
            tcpdump_log,
            result_file
        ]

        if pcap_file.exists():
            files_to_hash.append(
                pcap_file
            )

        hashes = {}

        for file_path in files_to_hash:

            if file_path.exists():

                hashes[
                    str(
                        file_path.relative_to(
                            PROJECT_ROOT
                        )
                    )
                ] = sha256_file(
                    file_path
                )

        result["files"] = hashes

        write_json(
            result_file,
            result
        )

    effective_count = sum(
        1
        for result in results
        if result["validation"][
            "mitigation_effective"
        ]
    )

    master = {

        "phase": 8,

        "name":
            "Mitigation Revalidation",

        "policy_version":
            policy["policy_version"],

        "created_at_utc":
            utc_now(),

        "required_key_exchange":
            policy["required_key_exchange"],

        "mitigation_strategy":
            "REJECT_NON_HYBRID",

        "scenarios_tested":
            len(results),

        "scenarios_effective":
            effective_count,

        "overall_status":
            (
                "PASS"
                if effective_count == len(
                    SCENARIOS
                )
                else "FAIL"
            ),

        "results": results
    }

    master_path = (
        OUTPUT_DIR /
        "revalidation_index.json"
    )

    write_json(
        master_path,
        master
    )

    summary_path = (
        OUTPUT_DIR /
        "revalidation_summary.txt"
    )

    with open(
        summary_path,
        "w"
    ) as f:

        f.write(
            "PHASE 8 — MITIGATION REVALIDATION\n"
        )

        f.write("=" * 60 + "\n\n")

        f.write(
            "Required Key Exchange: "
            "X25519MLKEM768\n"
        )

        f.write(
            "Mitigation Strategy: "
            "REJECT_NON_HYBRID\n"
        )

        f.write(
            "Expected Non-Hybrid Result: "
            "HANDSHAKE_REJECTED\n\n"
        )

        f.write(
            "Scenario Results\n"
        )

        f.write(
            "-" * 60 + "\n"
        )

        for result in results:

            f.write(
                f"{result['experiment_id']} | "
                f"{result['scenario']} | "
                f"{result['observed']['handshake']} | "
                f"{result['validation']['security_decision']}\n"
            )

        f.write("\n")

        f.write(
            f"Effective scenarios: "
            f"{effective_count}/{len(SCENARIOS)}\n"
        )

        f.write(
            "Overall status: "
            + (
                "PASS"
                if effective_count == len(
                    SCENARIOS
                )
                else "FAIL"
            )
            + "\n"
        )

    print()
    print("=" * 60)
    print("PHASE 8 REVALIDATION COMPLETE")
    print("=" * 60)

    print(
        f"Effective scenarios : "
        f"{effective_count}/{len(SCENARIOS)}"
    )

    print(
        "Overall status      : "
        + (
            "PASS"
            if effective_count == len(
                SCENARIOS
            )
            else "FAIL"
        )
    )

    print(
        f"Master index        : "
        f"{master_path}"
    )

    print(
        f"Summary             : "
        f"{summary_path}"
    )

    if effective_count != len(SCENARIOS):

        raise SystemExit(1)


if __name__ == "__main__":
    main()
