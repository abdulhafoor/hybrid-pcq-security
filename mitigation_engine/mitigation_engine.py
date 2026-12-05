#!/usr/bin/env python3

import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone


PROJECT_ROOT = Path(__file__).resolve().parents[1]

POLICY_FILE = PROJECT_ROOT / "configs/mitigation/mitigation_policy.json"
OUTPUT_DIR = PROJECT_ROOT / "evidence/mitigation"

ATTACK_RUNS = {
    "RUN-0013": "downgrade",
    "RUN-0014": "fallback",
    "RUN-0015": "negotiation"
}


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_file(path):
    h = hashlib.sha256()

    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)

    return h.hexdigest()


def load_json(path):
    with open(path, "r") as f:
        return json.load(f)


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w") as f:
        json.dump(data, f, indent=2)

    return path


def build_enforcement_profile(policy):

    enforcement = policy["enforcement"]

    return {
        "profile_name": "HYBRID_ONLY_TLS13",
        "protocol": enforcement["tls_protocol"],
        "required_group": enforcement["required_group"],
        "allow_classical_fallback": enforcement["allow_classical_fallback"],
        "allow_pqc_only": enforcement["allow_pqc_only"],
        "server_enforcement": {
            "tls_protocol": "TLSv1.3",
            "openssl_group": enforcement["required_group"],
            "action_on_mismatch": "REJECT_CONNECTION"
        }
    }


def main():

    print("=" * 60)
    print("PHASE 7 MITIGATION ENGINE")
    print("=" * 60)

    policy = load_json(POLICY_FILE)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    enforcement_profile = build_enforcement_profile(policy)

    profile_path = OUTPUT_DIR / "hybrid_only_enforcement_profile.json"

    write_json(profile_path, enforcement_profile)

    print()
    print("Mitigation Policy:")
    print(f"  Required KEX : {policy['required_key_exchange']}")
    print("  Classical fallback: DISABLED")
    print("  PQC-only fallback: DISABLED")
    print("  Mismatch action: REJECT_CONNECTION")

    results = []

    for run_id, attack_type in ATTACK_RUNS.items():

        print()
        print("-" * 60)
        print(f"MITIGATING: {run_id}")
        print("-" * 60)

        validation_file = (
            PROJECT_ROOT
            / "evidence"
            / run_id
            / "validation_result.json"
        )

        if not validation_file.exists():

            print(
                f"[FAIL] Validation artifact missing: "
                f"{validation_file}"
            )

            continue

        validation_result = load_json(validation_file)

        validation = validation_result.get("validation", {})

        validation_status = validation.get(
            "validation_status",
            "UNKNOWN"
        )

        security_decision = validation.get(
            "security_decision",
            "UNKNOWN"
        )

        action_config = policy["mitigation_actions"].get(attack_type)

        if action_config is None:

            print(
                f"[FAIL] No mitigation action defined "
                f"for {attack_type}"
            )

            continue

        result = {
            "run_id": run_id,
            "phase": 7,
            "attack_type": attack_type,

            "source_validation": {
                "artifact": str(
                    validation_file.relative_to(PROJECT_ROOT)
                ),
                "validation_status": validation_status,
                "security_decision": security_decision
            },

            "mitigation": {
                "action": action_config["action"],
                "reason": action_config["reason"],
                "required_key_exchange":
                    policy["required_key_exchange"],
                "allow_classical_fallback": False,
                "allow_pqc_only": False,
                "connection_behavior":
                    "REJECT_CONNECTION"
            },

            "enforcement_profile":
                "HYBRID_ONLY_TLS13",

            "mitigation_status": "APPLIED",

            "revalidation_status":
                "PENDING_PHASE_8",

            "created_at_utc": utc_now()
        }

        output_file = (
            OUTPUT_DIR /
            f"{run_id}_mitigation.json"
        )

        write_json(output_file, result)

        print(
            f"Validation Status : {validation_status}"
        )

        print(
            f"Security Decision : {security_decision}"
        )

        print(
            f"Attack Type       : {attack_type}"
        )

        print(
            f"Mitigation Action : "
            f"{action_config['action']}"
        )

        print(
            "Required KEX      : X25519MLKEM768"
        )

        print(
            "Fallback          : DISABLED"
        )

        print(
            "Connection        : REJECT_CONNECTION"
        )

        print(
            "Mitigation Status : APPLIED"
        )

        print(
            "Revalidation      : PENDING_PHASE_8"
        )

        results.append(result)

    master = {

        "phase": 7,

        "name":
            "Mitigation Engine",

        "policy_version":
            policy["policy_version"],

        "created_at_utc":
            utc_now(),

        "required_key_exchange":
            policy["required_key_exchange"],

        "mitigation_strategy":
            "REJECT_NON_HYBRID",

        "results":
            results,

        "enforcement_profile": {

            "path":
                str(
                    profile_path.relative_to(
                        PROJECT_ROOT
                    )
                ),

            "sha256":
                sha256_file(profile_path)
        },

        "phase_8_revalidation_required":
            True
    }

    master_path = (
        OUTPUT_DIR /
        "mitigation_index.json"
    )

    write_json(master_path, master)

    summary_path = (
        OUTPUT_DIR /
        "mitigation_summary.txt"
    )

    with open(summary_path, "w") as f:

        f.write(
            "PHASE 7 — MITIGATION ENGINE\n"
        )

        f.write(
            "=" * 60 + "\n\n"
        )

        f.write(
            "Required Hybrid Key Exchange: "
            "X25519MLKEM768\n"
        )

        f.write(
            "Classical Fallback: DISABLED\n"
        )

        f.write(
            "PQC-only Fallback: DISABLED\n"
        )

        f.write(
            "Mismatch Action: "
            "REJECT_CONNECTION\n\n"
        )

        f.write(
            "Mitigation Results\n"
        )

        f.write(
            "-" * 60 + "\n"
        )

        for result in results:

            f.write(
                f"{result['run_id']} | "
                f"{result['attack_type']} | "
                f"{result['mitigation']['action']} | "
                f"{result['mitigation_status']}\n"
            )

        f.write("\n")

        f.write(
            "IMPORTANT:\n"
        )

        f.write(
            "Phase 7 applies the mitigation policy "
            "to each validated controlled attack "
            "scenario.\n"
        )

        f.write(
            "Effectiveness of the mitigation is "
            "intentionally reserved for Phase 8 "
            "revalidation.\n"
        )

    print()
    print("=" * 60)
    print("PHASE 7 MITIGATION COMPLETE")
    print("=" * 60)

    print(
        f"Mitigations Applied : {len(results)}/3"
    )

    print(
        f"Master index : {master_path}"
    )

    print(
        f"Summary      : {summary_path}"
    )

    print(
        f"Profile      : {profile_path}"
    )

    if len(results) != len(ATTACK_RUNS):

        print()
        print(
            "[ERROR] Not all attack scenarios "
            "received mitigation."
        )

        raise SystemExit(1)


if __name__ == "__main__":
    main()
