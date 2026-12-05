import argparse
import csv
import json
import math
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
POLICY_FILE = ROOT / "configs/integration/phase12_policy.json"
INTEGRATION_FILE = ROOT / "configs/integration/integration_policy.json"

FEATURES = [
    "e2c_total_bytes",
    "e4_entropy_h",
    "e6b_flow_duration_ms",
    "e2_client_record_len",
    "e3_cert_parsed",
    "e1_alg_suite_Unknown(0x11eb)",
    "e1_alg_suite_Unknown(0x11ec)",
    "e1_alg_suite_mlkem1024",
    "e1_alg_suite_mlkem768",
    "e1_alg_suite_x25519",
    "e1_alg_suite_nan",
    "e8_proto_context_TLSv1.2_or_older",
    "e8_proto_context_TLSv1.3"
]

SCHEMA = "HybridPQC-Dataset-C-v1"


def read_json(path):
    with Path(path).open(encoding="utf-8") as f:
        return json.load(f)



def load_evidence(run_id):
    candidates = [
        ROOT / "evidence" / run_id,
        ROOT / "evidence" / "revalidation" / run_id,
    ]

    folder = next((path for path in candidates if path.is_dir()), None)

    if folder is None:
        matches = [
            path for path in (ROOT / "evidence").rglob(run_id)
            if path.is_dir() and "phase12" not in path.parts
        ]
        if not matches:
            raise FileNotFoundError(
                f"Evidence folder not found for {run_id}"
            )
        folder = matches[0]

    if run_id.startswith("REVAL-"):
        names = (
            "revalidation_result.json",
            "normalized_evidence.json",
            "result.json",
        )
    else:
        names = (
            "attack_result.json",
            "normalized_evidence.json",
            "result.json",
            "revalidation_result.json",
        )

    evidence_file = next(
        (folder / name for name in names if (folder / name).is_file()),
        None,
    )

    if evidence_file is None:
        raise FileNotFoundError(
            f"No recognized evidence JSON found in {folder}"
        )

    evidence = read_json(evidence_file)

    validation_file = folder / "validation_result.json"
    validation = (
        read_json(validation_file)
        if validation_file.is_file()
        else {}
    )

    return (
        evidence,
        validation,
        evidence_file,
        validation_file if validation_file.is_file() else None,
    )


def protocol_assurance(evidence, validation, policy):
    # Revalidation records have their own nested evidence schema.
    if (
        isinstance(evidence.get("observed"), dict)
        and isinstance(evidence.get("mitigation"), dict)
        and isinstance(evidence.get("validation"), dict)
    ):
        observed = evidence["observed"]
        mitigation = evidence["mitigation"]
        attack = evidence.get("attack") or {}
        result_validation = evidence["validation"]

        required_group = mitigation.get(
            "required_key_exchange",
            policy["required_key_exchange"],
        )
        attempted_group = attack.get("requested_key_exchange")
        handshake = observed.get("handshake")
        rejection_detected = observed.get("rejection_detected") is True
        effective = result_validation.get("mitigation_effective") is True

        if effective and handshake == "REJECTED" and rejection_detected:
            decision = "MITIGATION_EFFECTIVE"
            findings = [
                "NON_HYBRID_HANDSHAKE_REJECTED",
                "MITIGATION_EFFECTIVENESS_CONFIRMED",
            ]
        elif handshake == "SUCCESS" or not effective:
            decision = "MITIGATION_INEFFECTIVE"
            findings = ["MITIGATION_DID_NOT_CONFIRMLY_BLOCK_ATTEMPT"]
        else:
            decision = "MITIGATION_UNVERIFIED"
            findings = ["INSUFFICIENT_REVALIDATION_EVIDENCE"]

        return {
            "security_decision": decision,
            "confirmed_policy_violation": False,
            "mitigation_effective": effective,
            "expected_protocol": policy["required_protocol"],
            "observed_protocol": observed.get("protocol") or None,
            "expected_key_exchange": required_group,
            "observed_key_exchange": None,
            "attempted_key_exchange": attempted_group,
            "handshake": handshake,
            "certificate_validation": "NOT_REPORTED",
            "rejection_detected": rejection_detected,
            "scenario": evidence.get("scenario"),
            "mitigation_strategy": mitigation.get("strategy"),
            "findings": findings,
            "authority": "REVALIDATION_MITIGATION_EVIDENCE",
        }

    # Standard baseline and attack evidence.
    tls = evidence.get("tls") or {}
    config = evidence.get("configuration") or {}
    validation_block = evidence.get("validation") or {}
    validation_policy = (
        (validation.get("validation") or {}).get("policy") or {}
    )

    expected_group = (
        evidence.get("policy_key_exchange")
        or validation_policy.get("required_key_exchange")
        or config.get("requested_key_exchange")
        or policy["required_key_exchange"]
    )

    observed_group = (
        tls.get("negotiated_group")
        or evidence.get("observed_key_exchange")
    )

    # Classical OpenSSL evidence may expose the negotiated group
    # through peer_temp_key while negotiated_group remains empty.
    if not observed_group:
        peer_temp_key = (
            tls.get("peer_temp_key")
            or evidence.get("peer_temp_key")
        )
        if peer_temp_key:
            observed_group = str(peer_temp_key).split(",", 1)[0].strip() or None

    # Use a successful Phase 6 key-exchange check as a fallback.
    if not observed_group:
        checks = (validation.get("validation") or {}).get("checks") or []
        for check in checks:
            if (
                check.get("property") in (
                    "key_exchange",
                    "required_hybrid_key_exchange",
                )
                and check.get("passed") is True
                and check.get("observed")
            ):
                observed_group = str(check["observed"]).strip()
                break

    protocol = tls.get("protocol") or evidence.get("protocol")
    handshake = tls.get("handshake") or evidence.get("handshake")
    certificate = (
        validation_block.get("certificate_validation")
        or evidence.get("certificate_validation")
    )

    validation_decision = (
        (validation.get("validation") or {}).get("security_decision")
    )

    mismatch = bool(
        expected_group
        and observed_group
        and expected_group != observed_group
    )

    violation = (
        evidence.get("policy_violation") is True
        or mismatch
        or validation_decision == "CONTROLLED_VIOLATION_CONFIRMED"
    )

    findings = []

    if mismatch:
        findings.append("NEGOTIATED_KEY_EXCHANGE_DOES_NOT_MATCH_POLICY")

    if validation_decision == "CONTROLLED_VIOLATION_CONFIRMED":
        findings.append("VALIDATOR_CONFIRMED_CONTROLLED_VIOLATION")

    if violation:
        decision = "POLICY_VIOLATION_CONFIRMED"
    elif certificate == "FAIL":
        decision = "CERTIFICATE_VALIDATION_FAILURE"
    elif protocol != policy["required_protocol"]:
        decision = "TLS_PROTOCOL_POLICY_VIOLATION"
    elif handshake != "SUCCESS":
        decision = "HANDSHAKE_FAILURE"
    elif not expected_group or not observed_group:
        decision = "POLICY_UNVERIFIED"
    elif certificate != policy["required_certificate_validation"]:
        decision = "EVIDENCE_INCOMPLETE"
    else:
        decision = "ASSURANCE_PASS"
        findings.append("PROTOCOL_AND_KEY_EXCHANGE_POLICY_MATCH")

    return {
        "security_decision": decision,
        "confirmed_policy_violation": violation,
        "expected_protocol": policy["required_protocol"],
        "observed_protocol": protocol,
        "expected_key_exchange": expected_group,
        "observed_key_exchange": observed_group,
        "handshake": handshake,
        "certificate_validation": certificate,
        "findings": findings,
    }

def ml_inference(feature_path, policy):
    payload = read_json(feature_path)

    if payload.get("schema") != SCHEMA:
        raise ValueError("Incorrect Dataset C feature schema.")

    if payload.get("dataset_c_compatible") is not True:
        raise ValueError("Dataset C compatibility is not verified.")

    if not str(payload.get("source", "")).strip():
        raise ValueError("Feature provenance is missing.")

    features = payload.get("features")
    if not isinstance(features, dict) or set(features) != set(FEATURES):
        raise ValueError("Feature names do not exactly match Dataset C.")

    values = []
    for name in FEATURES:
        value = features[name]
        if isinstance(value, bool):
            number = float(value)
        elif isinstance(value, (int, float)):
            number = float(value)
        else:
            raise ValueError(f"Invalid feature value: {name}")

        if not math.isfinite(number):
            raise ValueError(f"Non-finite feature value: {name}")

        values.append(number)

    frame = pd.DataFrame([values], columns=FEATURES)
    model_path = ROOT / policy["ml"]["model_path"]
    model = joblib.load(model_path)

    if list(getattr(model, "feature_names_in_", [])) != FEATURES:
        raise ValueError("Model feature order mismatch.")

    if getattr(model, "n_features_in_", None) != 13:
        raise ValueError("Model must expect 13 features.")

    probabilities = model.predict_proba(frame)[0]
    estimator = model.named_steps["model"]
    classes = list(estimator.classes_)
    probability = float(probabilities[classes.index(1)])
    threshold = float(policy["ml"]["threshold"])
    prediction = int(probability >= threshold)

    return {
        "status": "ML_AVAILABLE",
        "model": str(model_path.relative_to(ROOT)),
        "feature_set": "C",
        "anomaly_probability": probability,
        "threshold": threshold,
        "prediction": prediction,
        "prediction_label": "ANOMALY" if prediction else "NORMAL",
        "source": payload["source"],
        "role": "ADVISORY_ONLY"
    }


def process_run(run_id, policy, feature_path=None):
    evidence, validation, evidence_file, validation_file = load_evidence(run_id)

    rules = protocol_assurance(evidence, validation, policy)

    ml = {
        "status": "ML_UNAVAILABLE",
        "reason": "No verified Dataset C-compatible feature vector supplied.",
        "role": "ADVISORY_ONLY"
    }

    if feature_path:
        try:
            ml = ml_inference(feature_path, policy)
        except Exception as exc:
            ml = {
                "status": "ML_ERROR",
                "error": f"{type(exc).__name__}: {exc}",
                "role": "ADVISORY_ONLY"
            }

    return {
        "phase": 12,
        "run_id": run_id,
        "processed_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_evidence": str(evidence_file.relative_to(ROOT)),
        "source_validation": (
            str(validation_file.relative_to(ROOT)) if validation_file else None
        ),
        "protocol_assurance": rules,
        "ml_assurance": ml,
        "final_security_decision": rules["security_decision"],
        "ml_can_override_security_decision": False
    }


def main():
    parser = argparse.ArgumentParser(description="Phase 12 PQC Assurance")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--run-id", nargs="+")
    group.add_argument("--all", action="store_true")
    parser.add_argument("--feature-json", type=Path)
    args = parser.parse_args()

    if args.feature_json and (not args.run_id or len(args.run_id) != 1):
        parser.error("--feature-json requires exactly one --run-id.")

    policy = read_json(POLICY_FILE)

    if args.all:
        integration = read_json(INTEGRATION_FILE)
        run_ids = []
        for key in (
            "baseline_runs",
            "orchestrated_baseline_runs",
            "attack_runs",
            "revalidation_runs"
        ):
            run_ids.extend(integration.get(key, []))
        run_ids = list(dict.fromkeys(run_ids))
    else:
        run_ids = args.run_id

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = ROOT / policy["output_directory"] / f"PHASE12-{stamp}"
    output.mkdir(parents=True, exist_ok=False)

    results = []

    for run_id in run_ids:
        print(f"\nProcessing {run_id}...")
        try:
            feature_path = args.feature_json if len(run_ids) == 1 else None
            result = process_run(run_id, policy, feature_path)
        except Exception as exc:
            result = {
                "phase": 12,
                "run_id": run_id,
                "final_security_decision": "EVIDENCE_PROCESSING_ERROR",
                "error": f"{type(exc).__name__}: {exc}",
                "ml_assurance": {"status": "ML_UNAVAILABLE"}
            }

        results.append(result)
        (output / f"{run_id}_assurance.json").write_text(
            json.dumps(result, indent=2), encoding="utf-8"
        )
        print("Decision:", result["final_security_decision"])
        print("ML:", result["ml_assurance"]["status"])

    with (output / "phase12_summary.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        fields = [
            "run_id", "final_security_decision",
            "expected_key_exchange", "observed_key_exchange", "ml_status"
        ]
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for item in results:
            rules = item.get("protocol_assurance", {})
            ml = item.get("ml_assurance", {})
            writer.writerow({
                "run_id": item["run_id"],
                "final_security_decision": item["final_security_decision"],
                "expected_key_exchange": rules.get("expected_key_exchange"),
                "observed_key_exchange": rules.get("observed_key_exchange"),
                "ml_status": ml.get("status")
            })

    print("\nPhase 12 complete.")
    print("Results:", output.relative_to(ROOT))


if __name__ == "__main__":
    main()
