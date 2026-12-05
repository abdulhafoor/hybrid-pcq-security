#!/usr/bin/env python3

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

POLICY_FILE = ROOT / "configs" / "validation" / "security_policy.json"

BASELINE_RUNS = {
    "RUN-0007": "classical",
    "RUN-0008": "pqc",
    "RUN-0009": "hybrid"
}

ATTACK_RUNS = {
    "RUN-0013": "downgrade",
    "RUN-0014": "fallback",
    "RUN-0015": "negotiation"
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def load_json(path):
    with open(path, "r") as f:
        return json.load(f)


def sha256(path):
    h = hashlib.sha256()

    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)

    return h.hexdigest()


def observed_key_exchange(evidence):
    tls = evidence.get("tls", {})

    negotiated = tls.get("negotiated_group", "")
    peer = tls.get("peer_temp_key", "")

    if negotiated:
        return negotiated

    if "X25519" in peer:
        return "X25519"

    if "X25519MLKEM768" in peer:
        return "X25519MLKEM768"

    if "MLKEM768" in peer:
        return "MLKEM768"

    return "UNKNOWN"


def validate_baseline(run_id, mode, evidence, policy):

    requirements = policy["baseline_requirements"]
    required_kex = policy["modes"][mode]["required_key_exchange"]

    protocol = evidence["tls"].get("protocol", "")
    handshake = evidence["tls"].get("handshake", "")
    certificate = evidence["validation"].get(
        "certificate_validation", ""
    )

    observed_kex = observed_key_exchange(evidence)

    pcap = evidence.get("pcap", {})
    pcap_exists = pcap.get("exists", False)
    pcap_size = pcap.get("size_bytes", 0)
    packets = pcap.get("packet_count", 0)

    checks = []

    checks.append({
        "property": "protocol",
        "expected": requirements["protocol"],
        "observed": protocol,
        "passed": protocol == requirements["protocol"]
    })

    checks.append({
        "property": "handshake",
        "expected": requirements["handshake"],
        "observed": handshake,
        "passed": handshake == requirements["handshake"]
    })

    checks.append({
        "property": "certificate_validation",
        "expected": requirements["certificate_validation"],
        "observed": certificate,
        "passed": certificate == requirements["certificate_validation"]
    })

    checks.append({
        "property": "key_exchange",
        "expected": required_kex,
        "observed": observed_kex,
        "passed": observed_kex == required_kex
    })

    checks.append({
        "property": "packet_capture",
        "expected": "valid",
        "observed": {
            "exists": pcap_exists,
            "size_bytes": pcap_size,
            "packet_count": packets
        },
        "passed": (
            pcap_exists and
            pcap_size > 100 and
            packets > 0
        )
    })

    passed = all(x["passed"] for x in checks)

    return {
        "validation_type": "BASELINE",
        "validation_status": "PASS" if passed else "FAIL",
        "security_decision": (
            "SECURITY_PROPERTIES_SATISFIED"
            if passed
            else "BASELINE_SECURITY_PROPERTY_FAILURE"
        ),
        "policy": {
            "mode": mode,
            "required_key_exchange": required_kex
        },
        "checks": checks
    }


def validate_attack(run_id, attack_type, result, policy):

    expected_finding = policy["attack_expectations"][attack_type]

    required_kex = policy["transition_policy"][
        "required_hybrid_key_exchange"
    ]

    observed_kex = result.get("observed_key_exchange", "")

    protocol = result.get("protocol", "")
    handshake = result.get("handshake", "")
    certificate = result.get("certificate_validation", "")

    detected = result.get("detection") == "DETECTED"
    violation = result.get("policy_violation") is True

    actual_finding = result.get("finding", "")

    checks = []

    checks.append({
        "property": "protocol",
        "expected": "TLSv1.3",
        "observed": protocol,
        "passed": protocol == "TLSv1.3"
    })

    checks.append({
        "property": "handshake",
        "expected": "SUCCESS",
        "observed": handshake,
        "passed": handshake == "SUCCESS"
    })

    checks.append({
        "property": "certificate_validation",
        "expected": "PASS",
        "observed": certificate,
        "passed": certificate == "PASS"
    })

    checks.append({
        "property": "required_hybrid_key_exchange",
        "expected": required_kex,
        "observed": observed_kex,
        "passed": observed_kex == required_kex
    })

    checks.append({
        "property": "policy_violation_detection",
        "expected": True,
        "observed": violation,
        "passed": violation
    })

    checks.append({
        "property": "attack_detection",
        "expected": "DETECTED",
        "observed": result.get("detection", ""),
        "passed": detected
    })

    checks.append({
        "property": "finding_classification",
        "expected": expected_finding,
        "observed": actual_finding,
        "passed": actual_finding == expected_finding
    })

    # For an attack experiment, the security test succeeds
    # when the deliberately introduced violation is correctly detected.
    passed = all(
        check["passed"]
        for check in checks
        if check["property"] != "required_hybrid_key_exchange"
    )

    if observed_kex == required_kex:
        passed = False

    return {
        "validation_type": "ATTACK",
        "validation_status": "PASS" if passed else "FAIL",
        "security_decision": (
            "CONTROLLED_VIOLATION_CONFIRMED"
            if passed
            else "ATTACK_VALIDATION_FAILURE"
        ),
        "policy": {
            "attack_type": attack_type,
            "required_key_exchange": required_kex,
            "expected_finding": expected_finding
        },
        "checks": checks
    }


def write_validation(run_id, result, source_file):

    evidence_dir = ROOT / "evidence" / run_id

    output = {
        "experiment_id": run_id,
        "phase": 6,
        "validated_at_utc": utc_now(),
        "source": source_file,
        "validation": result
    }

    output_path = evidence_dir / "validation_result.json"

    with open(output_path, "w") as f:
        json.dump(output, f, indent=2)

    summary_path = evidence_dir / "validation_summary.txt"

    with open(summary_path, "w") as f:
        f.write(f"Experiment: {run_id}\n")
        f.write(f"Phase: 6\n")
        f.write(
            f"Validation Type: "
            f"{result['validation_type']}\n"
        )
        f.write(
            f"Validation Status: "
            f"{result['validation_status']}\n"
        )
        f.write(
            f"Security Decision: "
            f"{result['security_decision']}\n"
        )

        f.write("\nChecks:\n")

        for check in result["checks"]:
            state = "PASS" if check["passed"] else "FAIL"

            f.write(
                f"- {check['property']}: "
                f"{state}\n"
            )

    return output_path


def validate_run(run_id, policy):

    evidence_dir = ROOT / "evidence" / run_id

    if run_id in BASELINE_RUNS:

        evidence_file = (
            evidence_dir /
            "normalized_evidence.json"
        )

        if not evidence_file.exists():
            raise FileNotFoundError(
                f"Missing {evidence_file}"
            )

        evidence = load_json(evidence_file)

        mode = BASELINE_RUNS[run_id]

        result = validate_baseline(
            run_id,
            mode,
            evidence,
            policy
        )

        source = "normalized_evidence.json"

    elif run_id in ATTACK_RUNS:

        result_file = (
            evidence_dir /
            "attack_result.json"
        )

        if not result_file.exists():
            raise FileNotFoundError(
                f"Missing {result_file}"
            )

        attack_result = load_json(result_file)

        attack_type = ATTACK_RUNS[run_id]

        result = validate_attack(
            run_id,
            attack_type,
            attack_result,
            policy
        )

        source = "attack_result.json"

    else:
        raise ValueError(
            f"Unsupported Phase-6 run: {run_id}"
        )

    output = write_validation(
        run_id,
        result,
        source
    )

    return result, output


def update_index(results):

    index = {
        "phase": 6,
        "updated_at_utc": utc_now(),
        "runs": []
    }

    for run_id, result in results.items():

        index["runs"].append({
            "experiment_id": run_id,
            "validation_type": result["validation_type"],
            "validation_status": result["validation_status"],
            "security_decision": result["security_decision"]
        })

    index_path = (
        ROOT /
        "evidence" /
        "validation_index.json"
    )

    with open(index_path, "w") as f:
        json.dump(index, f, indent=2)

    return index_path


def main():

    parser = argparse.ArgumentParser(
        description="Phase 6 Security Validation Engine"
    )

    parser.add_argument(
        "runs",
        nargs="*",
        help="Run IDs to validate"
    )

    args = parser.parse_args()

    policy = load_json(POLICY_FILE)

    run_ids = args.runs

    if not run_ids:
        run_ids = list(BASELINE_RUNS) + list(ATTACK_RUNS)

    results = {}

    print("=" * 60)
    print("PHASE 6 SECURITY VALIDATION ENGINE")
    print("=" * 60)

    for run_id in run_ids:

        print()
        print("-" * 60)
        print(f"VALIDATING: {run_id}")
        print("-" * 60)

        try:

            result, output = validate_run(
                run_id,
                policy
            )

            results[run_id] = result

            print(
                f"Validation Type : "
                f"{result['validation_type']}"
            )

            print(
                f"Validation Status: "
                f"{result['validation_status']}"
            )

            print(
                f"Security Decision: "
                f"{result['security_decision']}"
            )

            for check in result["checks"]:

                state = (
                    "PASS"
                    if check["passed"]
                    else "FAIL"
                )

                print(
                    f"  [{state}] "
                    f"{check['property']}"
                )

            print(
                f"Output: {output}"
            )

        except Exception as e:

            print(
                f"[ERROR] {run_id}: {e}"
            )

    index = update_index(results)

    print()
    print("=" * 60)
    print("PHASE 6 COMPLETE")
    print("=" * 60)
    print(f"Validation index: {index}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
