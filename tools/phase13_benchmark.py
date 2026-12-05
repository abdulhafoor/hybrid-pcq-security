#!/usr/bin/env python3
"""Repeated, randomized Phase 13 TLS baseline benchmark.

Creates a separate timed runner derived from experiments/run_test.sh and stores
all Phase 13 artifacts under evidence/phase13. It does not call the existing
orchestrator/collector, so the legacy evidence indexes are not changed.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import platform
import random
import shutil
import signal
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SOURCE_RUNNER = ROOT / "experiments" / "run_test.sh"
TIMED_RUNNER = ROOT / "experiments" / "run_test_phase13.sh"
PHASE13_ROOT = ROOT / "evidence" / "phase13"
SESSION_TAG = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
SESSION_ROOT = PHASE13_ROOT / "sessions" / SESSION_TAG
RUNS_ROOT = SESSION_ROOT / "runs"
MODES = ("classical", "pqc", "hybrid")
EXPECTED_GROUPS = {
    "classical": "X25519",
    "pqc": "MLKEM768",
    "hybrid": "X25519MLKEM768",
}
CSV_FIELDS = [
    "phase", "sequence", "run_id", "mode", "return_code", "runner_status",
    "protocol", "handshake_status", "certificate_validation", "expected_group",
    "negotiated_group", "group_match", "validated_success", "client_elapsed_ms",
    "pcap_size_bytes", "pcap_packet_count", "pcap_sha256", "timed_out",
    "error", "log_path",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_text(command: list[str], timeout: int = 10) -> str:
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
        return (result.stdout or result.stderr).strip()
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"


def prepare_timed_runner(session_tag: str) -> None:
    if not SOURCE_RUNNER.is_file():
        raise RuntimeError(f"Original runner not found: {SOURCE_RUNNER}")

    source = SOURCE_RUNNER.read_text()
    replacements = [
        (
            "sudo tcpdump " + "\\" + "\n",
            "sudo -n tcpdump " + "\\" + "\n",
        ),
        (
            'EVIDENCE_DIR="$PROJECT_ROOT/evidence/$RUN_ID"',
            f'EVIDENCE_DIR="$PROJECT_ROOT/evidence/phase13/sessions/{session_tag}/runs/$RUN_ID"',
        ),
        (
            'echo "[+] Running TLS client..."\n\nopenssl s_client \\\n',
            'echo "[+] Running TLS client..."\n\nHANDSHAKE_START_NS=$(date +%s%N)\nopenssl s_client \\\n',
        ),
        (
            'CLIENT_STATUS=$?\n',
            'CLIENT_STATUS=$?\nHANDSHAKE_END_NS=$(date +%s%N)\nHANDSHAKE_DURATION_NS=$((HANDSHAKE_END_NS - HANDSHAKE_START_NS))\n',
        ),
        (
            '  "pcap_size_bytes": $PCAP_SIZE\n',
            '  "pcap_size_bytes": $PCAP_SIZE,\n  "client_execution_duration_ns": $HANDSHAKE_DURATION_NS\n',
        ),
    ]

    for old, new in replacements:
        count = source.count(old)
        if count != 1:
            raise RuntimeError(
                "Could not safely prepare the Phase 13 runner. "
                f"Expected one occurrence of a source section, found {count}. "
                "The original runner has not been modified."
            )
        source = source.replace(old, new, 1)

    TIMED_RUNNER.write_text(source)
    TIMED_RUNNER.chmod(0o755)
    check = subprocess.run(
        ["bash", "-n", str(TIMED_RUNNER)], capture_output=True, text=True
    )
    if check.returncode != 0:
        TIMED_RUNNER.unlink(missing_ok=True)
        raise RuntimeError(f"Generated runner failed bash syntax check: {check.stderr}")


def packet_count(pcap_path: Path) -> int:
    if not pcap_path.is_file() or pcap_path.stat().st_size <= 24:
        return 0
    try:
        result = subprocess.run(
            ["tcpdump", "-nn", "-r", str(pcap_path)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        return sum(1 for line in result.stdout.splitlines() if line.strip())
    except (OSError, subprocess.TimeoutExpired):
        return 0


def run_one(phase: str, sequence: int, mode: str) -> dict[str, Any]:
    run_id = (
        f"P13-{SESSION_TAG}-WARMUP-{mode.upper()}-001"
        if phase == "warmup"
        else f"P13-{SESSION_TAG}-{mode.upper()}-{sequence:03d}"
    )
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    log_path = run_dir / "phase13_runner.log"
    timed_out = False
    error = ""
    return_code: int | None = None
    stdout = ""
    stderr = ""

    try:
        process = subprocess.Popen(
            ["bash", str(TIMED_RUNNER), run_id, mode],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            stdout, stderr = process.communicate(timeout=90)
            return_code = process.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            error = "runner exceeded 90-second timeout"
            process.send_signal(signal.SIGINT)
            try:
                stdout, stderr = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    stdout, stderr = process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    stdout, stderr = process.communicate()
            return_code = process.returncode
    except OSError as exc:
        error = f"could not launch runner: {exc}"

    log_path.write_text(
        f"STDOUT\n{stdout}\n\nSTDERR\n{stderr}\n"
    )
    result = load_json(run_dir / "result.json")
    pcap = run_dir / "traffic.pcap"
    pcap_size = pcap.stat().st_size if pcap.is_file() else 0
    pcap_packets = packet_count(pcap)
    pcap_hash = sha256_file(pcap) if pcap.is_file() else ""

    protocol = str(result.get("protocol", "") or "")
    handshake = str(result.get("handshake", "") or "")
    certificate = str(result.get("certificate_validation", "") or "")
    runner_status = str(result.get("status", "") or "")
    expected_group = EXPECTED_GROUPS[mode]
    negotiated_group = str(result.get("negotiated_group", "") or "").strip()
    peer_temp_key = str(result.get("peer_temp_key", "") or "").strip()
    if not negotiated_group and peer_temp_key:
        negotiated_group = peer_temp_key.split(",", 1)[0].strip()
    group_match: bool | None = (
        negotiated_group == expected_group if negotiated_group else None
    )

    elapsed_ns = result.get("client_execution_duration_ns")
    try:
        elapsed_ms = round(int(elapsed_ns) / 1_000_000, 4) if elapsed_ns is not None else ""
    except (TypeError, ValueError):
        elapsed_ms = ""

    validated_success = bool(
        not timed_out
        and return_code == 0
        and runner_status == "PASS"
        and protocol == "TLSv1.3"
        and handshake == "SUCCESS"
        and certificate == "PASS"
        and group_match is True
        and pcap_size > 100
        and pcap_packets > 0
    )

    if not error and not result:
        error = "result.json missing or unreadable"
    elif not error and not validated_success:
        error = "one or more runner / TLS / group / PCAP validation checks failed"

    return {
        "phase": phase,
        "sequence": sequence,
        "run_id": run_id,
        "mode": mode,
        "return_code": return_code if return_code is not None else "",
        "runner_status": runner_status,
        "protocol": protocol,
        "handshake_status": handshake,
        "certificate_validation": certificate,
        "expected_group": expected_group,
        "negotiated_group": negotiated_group,
        "group_match": group_match if group_match is not None else "UNKNOWN",
        "validated_success": validated_success,
        "client_elapsed_ms": elapsed_ms,
        "pcap_size_bytes": pcap_size,
        "pcap_packet_count": pcap_packets,
        "pcap_sha256": pcap_hash,
        "timed_out": timed_out,
        "error": error,
        "log_path": str(log_path.relative_to(ROOT)),
    }


def write_runs_csv(rows: list[dict[str, Any]]) -> None:
    path = SESSION_ROOT / "benchmark_runs.csv"
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return round(ordered[rank - 1], 4)


def describe(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0, "mean": None, "median": None, "std_dev": None,
                "min": None, "p95": None, "max": None}
    return {
        "n": len(values),
        "mean": round(statistics.mean(values), 4),
        "median": round(statistics.median(values), 4),
        "std_dev": round(statistics.stdev(values), 4) if len(values) > 1 else 0.0,
        "min": round(min(values), 4),
        "p95": percentile(values, 0.95),
        "max": round(max(values), 4),
    }


def build_summary(rows: list[dict[str, Any]], rounds: int, seed: int) -> dict[str, Any]:
    measured = [row for row in rows if row["phase"] == "measurement"]
    summary: dict[str, Any] = {
        "generated_at_utc": utc_now(),
        "design": {
            "modes": list(MODES),
            "repetitions_per_mode": rounds,
            "planned_measurements": rounds * len(MODES),
            "warmups_per_mode": 1,
            "random_seed": seed,
            "primary_latency_population": "validated successful measurement runs only",
            "latency_definition": (
                "Elapsed wall-clock time around the openssl s_client process; "
                "includes client process/session completion overhead and is not pure CPU cryptographic time."
            ),
        },
        "overall": {
            "measurement_attempts": len(measured),
            "validated_successes": sum(bool(row["validated_success"]) for row in measured),
            "failed_or_unvalidated_attempts": sum(not row["validated_success"] for row in measured),
        },
        "by_mode": {},
    }

    for mode in MODES:
        mode_rows = [row for row in measured if row["mode"] == mode]
        valid_rows = [row for row in mode_rows if row["validated_success"]]
        latency_values = [float(row["client_elapsed_ms"]) for row in valid_rows
                          if row["client_elapsed_ms"] != ""]
        pcap_values = [float(row["pcap_size_bytes"]) for row in valid_rows
                       if int(row["pcap_size_bytes"]) > 0]
        packet_values = [float(row["pcap_packet_count"]) for row in valid_rows
                         if int(row["pcap_packet_count"]) > 0]
        summary["by_mode"][mode] = {
            "attempts": len(mode_rows),
            "validated_successes": len(valid_rows),
            "failed_or_unvalidated": len(mode_rows) - len(valid_rows),
            "client_elapsed_ms_successful_runs": describe(latency_values),
            "pcap_size_bytes_successful_runs": describe(pcap_values),
            "pcap_packet_count_successful_runs": describe(packet_values),
        }
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=30,
                        help="measurement repetitions per mode (default: 30)")
    parser.add_argument("--seed", type=int, default=42,
                        help="randomization seed (default: 42)")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")

    for required in ("openssl", "tcpdump", "sudo"):
        if shutil.which(required) is None:
            print(f"[ERROR] Required command not found: {required}")
            return 2
    if subprocess.run(["sudo", "-n", "true"], check=False).returncode != 0:
        print("[ERROR] sudo authorization is unavailable in this terminal. Run 'sudo -v' in this same terminal and retry.")
        return 2

    PHASE13_ROOT.mkdir(parents=True, exist_ok=True)
    SESSION_ROOT.mkdir(parents=True, exist_ok=True)
    RUNS_ROOT.mkdir(parents=True, exist_ok=True)
    prepare_timed_runner(SESSION_TAG)

    rng = random.Random(args.seed)
    measurement_order: list[dict[str, Any]] = []
    for repetition in range(1, args.rounds + 1):
        block = list(MODES)
        rng.shuffle(block)
        for mode in block:
            measurement_order.append({"repetition": repetition, "mode": mode})

    manifest = {
        "project": "Hybrid-PQC Security Framework",
        "phase": "13.1 repeated baseline benchmark",
        "created_at_utc": utc_now(),
        "project_root": str(ROOT),
        "openssl_version": run_text(["openssl", "version", "-a"]),
        "cpu": run_text(["lscpu"]),
        "platform": platform.platform(),
        "python_version": sys.version,
        "design": {
            "rounds_per_mode": args.rounds,
            "warmups_per_mode": 1,
            "random_seed": args.seed,
            "measurement_order": measurement_order,
            "modes": list(MODES),
        },
        "isolation": (
            "Phase 13 run folders are stored under evidence/phase13/sessions/<session-id>/runs; "
            "the original experiments/run_test.sh and legacy evidence indexes are not modified."
        ),
    }
    manifest["session_id"] = SESSION_TAG
    (SESSION_ROOT / "benchmark_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n"
    )

    print("=" * 68)
    print(" PHASE 13.1 — RANDOMIZED TLS BASELINE BENCHMARK")
    print("=" * 68)
    print(f"Repetitions per mode : {args.rounds}")
    print(f"Total measurements   : {args.rounds * len(MODES)}")
    print("Warmups              : 1 per mode (excluded from statistics)")
    print(f"Random seed          : {args.seed}")
    print(f"Evidence directory   : {SESSION_ROOT}")
    print("\n[1/2] Running one excluded warmup per mode...")

    rows: list[dict[str, Any]] = []
    warmup_modes = list(MODES)
    rng.shuffle(warmup_modes)
    interrupted = False
    try:
        warmups_ok = True
        for index, mode in enumerate(warmup_modes, start=1):
            row = run_one("warmup", index, mode)
            rows.append(row)
            write_runs_csv(rows)
            print(f"  Warmup {index}/{len(MODES)} {mode}: "
                  f"{'PASS' if row['validated_success'] else 'CHECK LOG'}")
            if not row["validated_success"]:
                warmups_ok = False
                print("[!] Warm-up validation failed; stopping before the measurement stage.")
                break

        if warmups_ok:
            print("\n[2/2] Running randomized measurement sequence...")
            for index, item in enumerate(measurement_order, start=1):
                row = run_one("measurement", index, item["mode"])
                rows.append(row)
                write_runs_csv(rows)
                state = "PASS" if row["validated_success"] else "FAILED/UNVALIDATED"
                elapsed = row["client_elapsed_ms"]
                elapsed_text = f"{elapsed} ms" if elapsed != "" else "n/a"
                print(f"  {index:03d}/{len(measurement_order)} "
                      f"{item['mode']:<9} {state:<18} client={elapsed_text}")
    except KeyboardInterrupt:
        interrupted = True
        print("\n[!] Interrupted by user. Saving completed measurements.")
    finally:
        write_runs_csv(rows)
        summary = build_summary(rows, args.rounds, args.seed)
        (SESSION_ROOT / "benchmark_summary.json").write_text(
            json.dumps(summary, indent=2) + "\n"
        )
        flat_rows = []
        for mode, stats in summary["by_mode"].items():
            latency = stats["client_elapsed_ms_successful_runs"]
            flat_rows.append({
                "mode": mode,
                "attempts": stats["attempts"],
                "validated_successes": stats["validated_successes"],
                "failed_or_unvalidated": stats["failed_or_unvalidated"],
                **{f"client_elapsed_ms_{key}": value for key, value in latency.items()},
            })
        with (SESSION_ROOT / "benchmark_summary.csv").open("w", newline="") as handle:
            fields = list(flat_rows[0].keys()) if flat_rows else ["mode"]
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(flat_rows)

    print("\n" + "=" * 68)
    print(" PHASE 13.1 RESULTS")
    print("=" * 68)
    for mode in MODES:
        stats = summary["by_mode"][mode]
        latency = stats["client_elapsed_ms_successful_runs"]
        print(f"{mode:<10} success {stats['validated_successes']}/{stats['attempts']} | "
              f"mean {latency['mean']} ms | median {latency['median']} ms | "
              f"p95 {latency['p95']} ms")
    print(f"\nRuns CSV    : {SESSION_ROOT / 'benchmark_runs.csv'}")
    print(f"Summary JSON: {SESSION_ROOT / 'benchmark_summary.json'}")
    print(f"Summary CSV : {SESSION_ROOT / 'benchmark_summary.csv'}")
    print(f"Manifest    : {SESSION_ROOT / 'benchmark_manifest.json'}")
    print("Original runner and legacy indexes were left untouched.")
    return 130 if interrupted else 0


if __name__ == "__main__":
    sys.exit(main())
