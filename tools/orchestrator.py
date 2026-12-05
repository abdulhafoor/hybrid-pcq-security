#!/usr/bin/env python3

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

RUNNER = PROJECT_ROOT / "experiments" / "run_test.sh"
COLLECTOR = PROJECT_ROOT / "tools" / "collect_evidence.py"

CONFIG_ROOT = PROJECT_ROOT / "configs" / "experiments"
EVIDENCE_ROOT = PROJECT_ROOT / "evidence"


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_json(path):
    try:
        return json.loads(path.read_text())
    except Exception as exc:
        raise RuntimeError(f"Unable to read JSON file: {path}: {exc}")


def load_config(mode):
    path = CONFIG_ROOT / f"{mode}.json"

    if not path.exists():
        raise RuntimeError(f"Experiment configuration not found: {path}")

    return load_json(path)


def validate_config(config):
    if "experiment" not in config:
        raise RuntimeError("Configuration missing 'experiment' section.")

    experiment = config["experiment"]

    required = ["name", "mode", "expected"]

    for field in required:
        if field not in experiment:
            raise RuntimeError(
                f"Configuration missing required field: {field}"
            )

    expected_fields = [
        "protocol",
        "key_exchange",
        "certificate_validation",
        "handshake",
        "attack"
    ]

    for field in expected_fields:
        if field not in experiment["expected"]:
            raise RuntimeError(
                f"Configuration missing expected field: {field}"
            )


def validate_result(run_id, config):
    evidence_dir = EVIDENCE_ROOT / run_id
    normalized_path = evidence_dir / "normalized_evidence.json"
    result_path = evidence_dir / "result.json"

    if not result_path.exists():
        return False, ["result.json missing"]

    if not normalized_path.exists():
        return False, ["normalized_evidence.json missing"]

    result = load_json(result_path)
    evidence = load_json(normalized_path)

    expected = config["experiment"]["expected"]

    errors = []

    if result.get("status") != "PASS":
        errors.append(
            f"experiment status expected PASS, got {result.get('status')}"
        )

    tls = evidence.get("tls", {})
    validation = evidence.get("validation", {})
    attack = evidence.get("attack", {})

    if tls.get("protocol") != expected["protocol"]:
        errors.append(
            f"protocol expected {expected['protocol']}, "
            f"got {tls.get('protocol')}"
        )

    expected_group = expected["key_exchange"]

    observed_group = (
        tls.get("negotiated_group")
        or tls.get("peer_temp_key", "").split(",")[0]
    )

    if observed_group != expected_group:
        errors.append(
            f"key exchange expected {expected_group}, "
            f"got {observed_group or 'EMPTY'}"
        )

    if validation.get("certificate_validation") != expected["certificate_validation"]:
        errors.append(
            "certificate validation mismatch"
        )

    if tls.get("handshake") != expected["handshake"]:
        errors.append(
            "handshake status mismatch"
        )

    if attack.get("type") != expected["attack"]:
        errors.append(
            f"attack expected {expected['attack']}, "
            f"got {attack.get('type')}"
        )

    return len(errors) == 0, errors


def execute(command):
    print()
    print("[+] Executing:")
    print("    " + " ".join(str(x) for x in command))
    print()

    process = subprocess.run(
        command,
        cwd=PROJECT_ROOT
    )

    return process.returncode


def create_manifest(run_id, config, runner_return_code, validation_passed, errors):
    evidence_dir = EVIDENCE_ROOT / run_id
    result_path = evidence_dir / "result.json"
    normalized_path = evidence_dir / "normalized_evidence.json"

    result = load_json(result_path) if result_path.exists() else {}
    evidence = (
        load_json(normalized_path)
        if normalized_path.exists()
        else {}
    )

    manifest = {
        "orchestration": {
            "run_id": run_id,
            "orchestrated_at_utc": utc_now(),
            "configuration": config["experiment"]["name"],
            "mode": config["experiment"]["mode"]
        },

        "execution": {
            "runner": str(RUNNER.relative_to(PROJECT_ROOT)),
            "runner_return_code": runner_return_code
        },

        "expected": config["experiment"]["expected"],

        "observed": {
            "status": result.get("status", ""),
            "protocol": evidence.get("tls", {}).get("protocol", ""),
            "negotiated_group": evidence.get("tls", {}).get(
                "negotiated_group", ""
            ),
            "peer_temp_key": evidence.get("tls", {}).get(
                "peer_temp_key", ""
            ),
            "cipher_suite": evidence.get("tls", {}).get(
                "cipher_suite", ""
            ),
            "certificate_validation": evidence.get(
                "validation", {}
            ).get("certificate_validation", ""),
            "handshake": evidence.get("tls", {}).get(
                "handshake", ""
            ),
            "attack": evidence.get("attack", {}).get(
                "type", ""
            ),
            "pcap_size_bytes": evidence.get("pcap", {}).get(
                "size_bytes", 0
            ),
            "pcap_packet_count": evidence.get("pcap", {}).get(
                "packet_count", 0
            )
        },

        "validation": {
            "passed": validation_passed,
            "errors": errors
        }
    }

    manifest_path = evidence_dir / "orchestration_manifest.json"

    manifest_path.write_text(
        json.dumps(manifest, indent=2) + "\n"
    )

    return manifest_path


def update_orchestration_index(run_id, config, manifest_path):
    index_path = EVIDENCE_ROOT / "orchestration_index.json"

    if index_path.exists():
        index = load_json(index_path)
    else:
        index = {
            "project": "Hybrid-PQC Security Framework",
            "updated_at_utc": "",
            "runs": []
        }

    index["runs"] = [
        run for run in index.get("runs", [])
        if run.get("experiment_id") != run_id
    ]

    manifest = load_json(manifest_path)

    index["runs"].append({
        "experiment_id": run_id,
        "mode": config["experiment"]["mode"],
        "configuration": config["experiment"]["name"],
        "status": manifest["observed"]["status"],
        "validation_passed": manifest["validation"]["passed"],
        "protocol": manifest["observed"]["protocol"],
        "negotiated_group": manifest["observed"]["negotiated_group"],
        "pcap_size_bytes": manifest["observed"]["pcap_size_bytes"],
        "pcap_packet_count": manifest["observed"]["pcap_packet_count"]
    })

    index["runs"] = sorted(
        index["runs"],
        key=lambda x: x.get("experiment_id", "")
    )

    index["updated_at_utc"] = utc_now()

    index_path.write_text(
        json.dumps(index, indent=2) + "\n"
    )


def orchestrate(run_id, mode):
    print("=" * 65)
    print(" HYBRID-PQC EXPERIMENT ORCHESTRATOR")
    print("=" * 65)
    print(f"Run ID              : {run_id}")
    print(f"Mode                : {mode}")

    config = load_config(mode)
    validate_config(config)

    print(
        f"Configuration       : "
        f"{config['experiment']['name']}"
    )

    print(
        f"Expected Key        : "
        f"{config['experiment']['expected']['key_exchange']}"
    )

    print()
    print("[1/4] Configuration validated")

    runner_return_code = execute([
        str(RUNNER),
        run_id,
        mode
    ])

    print()
    print(f"[2/4] Experiment runner returned: {runner_return_code}")

    if runner_return_code != 0:
        print("[!] Experiment execution failed.")
        sys.exit(runner_return_code)

    collector_return_code = execute([
        sys.executable,
        str(COLLECTOR),
        run_id
    ])

    print()
    print(
        f"[3/4] Evidence collector returned: "
        f"{collector_return_code}"
    )

    if collector_return_code != 0:
        print("[!] Evidence collection failed.")
        sys.exit(1)

    validation_passed, errors = validate_result(
        run_id,
        config
    )

    evidence_dir = EVIDENCE_ROOT / run_id

    manifest_path = create_manifest(
        run_id,
        config,
        runner_return_code,
        validation_passed,
        errors
    )

    update_orchestration_index(
        run_id,
        config,
        manifest_path
    )

    print()
    print("[4/4] Orchestration validation completed")

    print()
    print("=" * 65)
    print(" ORCHESTRATION RESULT")
    print("=" * 65)

    if validation_passed:
        print("Status              : PASS")
        print("Policy Validation   : PASS")
    else:
        print("Status              : FLAG")
        print("Policy Validation   : FAIL")

        print()
        print("Validation Issues:")
        for error in errors:
            print(f"  - {error}")

    print()
    print(f"Evidence            : {evidence_dir}")
    print(f"Manifest            : {manifest_path}")
    print(
        f"Orchestration Index : "
        f"{EVIDENCE_ROOT / 'orchestration_index.json'}"
    )
    print("=" * 65)

    return 0 if validation_passed else 2


def main():
    parser = argparse.ArgumentParser(
        description="Hybrid-PQC Experiment Orchestrator"
    )

    parser.add_argument(
        "run_id",
        help="Experiment ID, e.g. RUN-0010"
    )

    parser.add_argument(
        "mode",
        choices=["classical", "pqc", "hybrid"],
        help="Experiment mode"
    )

    args = parser.parse_args()

    try:
        return orchestrate(
            args.run_id,
            args.mode
        )
    except KeyboardInterrupt:
        print("\n[!] Experiment interrupted.")
        return 130
    except Exception as exc:
        print(f"\n[!] Orchestrator error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
