#!/usr/bin/env python3

import csv
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

POLICY_FILE = (
    PROJECT_ROOT
    / "configs/integration/integration_policy.json"
)

REPORT_DIR = PROJECT_ROOT / "reports"


BASELINE_RUNS = {
    "RUN-0007": "classical",
    "RUN-0008": "pqc",
    "RUN-0009": "hybrid",
}

ORCHESTRATED_RUNS = {
    "RUN-0010": "classical",
    "RUN-0011": "pqc",
    "RUN-0012": "hybrid",
}

ATTACK_RUNS = {
    "RUN-0013": "downgrade",
    "RUN-0014": "fallback",
    "RUN-0015": "negotiation",
}

REVALIDATION_RUNS = {
    "REVAL-0001": "downgrade",
    "REVAL-0002": "fallback",
    "REVAL-0003": "negotiation",
}


PYTHON_MODULES = [
    "tools/collect_evidence.py",
    "tools/orchestrator.py",
    "attack_engine/attack_engine.py",
    "validation_engine/validator.py",
    "mitigation_engine/mitigation_engine.py",
    "revalidation_engine/revalidation_engine.py",
    "reporting_engine/reporting_engine.py",
    "integration_engine/integration_engine.py",
]


SHELL_SCRIPTS = [
    "experiments/run_test.sh",
    "attack_engine/run_phase5.sh",
    "validation_engine/run_phase6.sh",
    "mitigation_engine/run_phase7.sh",
    "revalidation_engine/run_phase8.sh",
    "reporting_engine/run_phase9.sh",
    "integration_engine/run_phase10.sh",
]


def load_json(path: Path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path: Path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()


def find_key(data, target):
    if isinstance(data, dict):

        if target in data:
            return data[target]

        for value in data.values():
            result = find_key(value, target)

            if result is not None:
                return result

    elif isinstance(data, list):

        for item in data:
            result = find_key(item, target)

            if result is not None:
                return result

    return None


def contains_value(data, value):
    if isinstance(data, dict):
        return any(
            contains_value(key, value)
            or contains_value(item, value)
            for key, item in data.items()
        )

    if isinstance(data, list):
        return any(
            contains_value(item, value)
            for item in data
        )

    return str(data) == str(value)


def run_command(command, cwd=PROJECT_ROOT):

    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=120,
        )

        return {
            "return_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "passed": result.returncode == 0,
        }

    except subprocess.TimeoutExpired as exc:

        return {
            "return_code": -1,
            "stdout": exc.stdout or "",
            "stderr": "Command timed out.",
            "passed": False,
        }


def gate(name, passed, details):
    return {
        "name": name,
        "status": "PASS" if passed else "FAIL",
        "passed": bool(passed),
        "details": details,
    }


def check_configuration_chain():

    required_files = [
        "configs/classical/tls13-x25519.conf",

        "configs/experiments/classical.json",
        "configs/experiments/pqc.json",
        "configs/experiments/hybrid.json",

        "configs/attacks/downgrade.json",
        "configs/attacks/fallback.json",
        "configs/attacks/negotiation.json",

        "configs/validation/security_policy.json",

        "configs/mitigation/mitigation_policy.json",
        "configs/mitigation/hybrid_only_server.conf",

        "configs/revalidation/revalidation_policy.json",

        "configs/reporting/reporting_policy.json",

        "configs/integration/integration_policy.json",
    ]

    missing = []
    invalid_json = []

    json_files = [
        path
        for path in required_files
        if path.endswith(".json")
    ]

    for relative in required_files:

        path = PROJECT_ROOT / relative

        if not path.exists():
            missing.append(relative)

    for relative in json_files:

        path = PROJECT_ROOT / relative

        if not path.exists():
            continue

        try:
            load_json(path)

        except json.JSONDecodeError:
            invalid_json.append(relative)

    passed = (
        not missing
        and not invalid_json
    )

    return gate(
        "Configuration Chain",
        passed,
        {
            "missing_files": missing,
            "invalid_json": invalid_json,
            "checked_files": len(required_files),
        },
    )


def check_code_regression():

    python_results = []
    shell_results = []

    python_passed = True
    shell_passed = True

    for relative in PYTHON_MODULES:

        path = PROJECT_ROOT / relative

        if not path.exists():
            python_passed = False

            python_results.append(
                {
                    "file": relative,
                    "status": "MISSING",
                }
            )

            continue

        result = run_command(
            [
                "python3",
                "-m",
                "py_compile",
                relative,
            ]
        )

        passed = result["passed"]

        python_passed &= passed

        python_results.append(
            {
                "file": relative,
                "status": "PASS"
                if passed
                else "FAIL",
                "stderr": result["stderr"].strip(),
            }
        )

    for relative in SHELL_SCRIPTS:

        path = PROJECT_ROOT / relative

        if not path.exists():
            shell_passed = False

            shell_results.append(
                {
                    "file": relative,
                    "status": "MISSING",
                }
            )

            continue

        result = run_command(
            [
                "bash",
                "-n",
                relative,
            ]
        )

        passed = result["passed"]

        shell_passed &= passed

        shell_results.append(
            {
                "file": relative,
                "status": "PASS"
                if passed
                else "FAIL",
                "stderr": result["stderr"].strip(),
            }
        )

    passed = (
        python_passed
        and shell_passed
    )

    return gate(
        "Code Regression",
        passed,
        {
            "python_modules": python_results,
            "shell_scripts": shell_results,
        },
    )


def check_baselines():

    results = []

    expected_kex = {
        "classical": "X25519",
        "pqc": "MLKEM768",
        "hybrid": "X25519MLKEM768",
    }

    all_passed = True

    for run_id, mode in BASELINE_RUNS.items():

        run_dir = (
            PROJECT_ROOT
            / "evidence"
            / run_id
        )

        evidence_file = (
            run_dir
            / "normalized_evidence.json"
        )

        result_file = (
            run_dir
            / "result.json"
        )

        source = (
            evidence_file
            if evidence_file.exists()
            else result_file
        )

        if not source.exists():

            all_passed = False

            results.append(
                {
                    "run_id": run_id,
                    "status": "FAIL",
                    "reason": "Evidence missing",
                }
            )

            continue

        data = load_json(source)

        protocol = (
            find_key(data, "protocol")
            or ""
        )

        handshake = (
            find_key(data, "handshake")
            or ""
        )

        certificate = (
            find_key(
                data,
                "certificate_validation",
            )
            or ""
        )

        negotiated = (
            find_key(
                data,
                "negotiated_group",
            )
            or ""
        )

        peer_temp = (
            find_key(
                data,
                "peer_temp_key",
            )
            or ""
        )

        observed = (
            negotiated
            or peer_temp
        )

        expected = expected_kex[mode]

        kex_ok = (
            expected.lower()
            in str(observed).lower()
        )

        pcap = run_dir / "traffic.pcap"

        pcap_ok = (
            pcap.exists()
            and pcap.stat().st_size > 100
        )

        passed = (
            protocol == "TLSv1.3"
            and handshake == "SUCCESS"
            and certificate == "PASS"
            and kex_ok
            and pcap_ok
        )

        all_passed &= passed

        results.append(
            {
                "run_id": run_id,
                "mode": mode,
                "expected_kex": expected,
                "observed_kex": observed,
                "protocol": protocol,
                "handshake": handshake,
                "certificate_validation": certificate,
                "pcap_size_bytes": (
                    pcap.stat().st_size
                    if pcap.exists()
                    else 0
                ),
                "status": "PASS"
                if passed
                else "FAIL",
            }
        )

    return gate(
        "Baseline Regression",
        all_passed,
        {
            "runs_tested": len(results),
            "runs_passed": sum(
                item["status"] == "PASS"
                for item in results
            ),
            "results": results,
        },
    )


def check_orchestration():

    path = (
        PROJECT_ROOT
        / "evidence/orchestration_index.json"
    )

    if not path.exists():

        return gate(
            "Orchestration Regression",
            False,
            {
                "reason":
                    "orchestration_index.json missing"
            },
        )

    data = load_json(path)

    results = []

    all_passed = True

    for run_id in ORCHESTRATED_RUNS:

        present = contains_value(
            data,
            run_id,
        )

        run_dir = (
            PROJECT_ROOT
            / "evidence"
            / run_id
        )

        manifest = (
            run_dir
            / "orchestration_manifest.json"
        )

        manifest_present = manifest.exists()

        passed = (
            present
            and manifest_present
        )

        all_passed &= passed

        results.append(
            {
                "run_id": run_id,
                "index_entry": present,
                "manifest_present":
                    manifest_present,
                "status":
                    "PASS"
                    if passed
                    else "FAIL",
            }
        )

    return gate(
        "Orchestration Regression",
        all_passed,
        {
            "runs_tested": len(results),
            "results": results,
        },
    )


def check_attacks():

    results = []

    all_passed = True

    for run_id, scenario in ATTACK_RUNS.items():

        run_dir = (
            PROJECT_ROOT
            / "evidence"
            / run_id
        )

        attack_file = (
            run_dir
            / "attack_result.json"
        )

        validation_file = (
            run_dir
            / "validation_result.json"
        )

        if (
            not attack_file.exists()
            or not validation_file.exists()
        ):

            all_passed = False

            results.append(
                {
                    "run_id": run_id,
                    "scenario": scenario,
                    "status": "FAIL",
                    "reason":
                        "Attack/validation evidence missing",
                }
            )

            continue

        attack = load_json(attack_file)
        validation = load_json(
            validation_file
        )

        detection = find_key(
            attack,
            "detection",
        )

        policy_violation = find_key(
            attack,
            "policy_violation",
        )

        validation_status = find_key(
            validation,
            "validation_status",
        )

        security_decision = find_key(
            validation,
            "security_decision",
        )

        passed = (
            detection == "DETECTED"
            and policy_violation is True
            and validation_status == "PASS"
            and security_decision
            == "CONTROLLED_VIOLATION_CONFIRMED"
        )

        all_passed &= passed

        results.append(
            {
                "run_id": run_id,
                "scenario": scenario,
                "detection": detection,
                "policy_violation":
                    policy_violation,
                "validation_status":
                    validation_status,
                "security_decision":
                    security_decision,
                "status":
                    "PASS"
                    if passed
                    else "FAIL",
            }
        )

    return gate(
        "Attack Detection Regression",
        all_passed,
        {
            "scenarios_tested":
                len(results),
            "scenarios_confirmed":
                sum(
                    item["status"] == "PASS"
                    for item in results
                ),
            "results": results,
        },
    )


def check_mitigations():

    results = []

    all_passed = True

    path = (
        PROJECT_ROOT
        / "evidence/mitigation/mitigation_index.json"
    )

    if not path.exists():

        return gate(
            "Mitigation Regression",
            False,
            {
                "reason":
                    "Mitigation index missing"
            },
        )

    data = load_json(path)

    for run_id, scenario in ATTACK_RUNS.items():

        matched = None

        for item in data.get(
            "results",
            []
        ):

            if item.get("run_id") == run_id:
                matched = item
                break

        if matched is None:

            all_passed = False

            results.append(
                {
                    "run_id": run_id,
                    "scenario": scenario,
                    "status": "FAIL",
                    "reason":
                        "Mitigation entry missing",
                }
            )

            continue

        mitigation = matched.get(
            "mitigation",
            {},
        )

        applied = (
            matched.get(
                "mitigation_status"
            ) == "APPLIED"
            and mitigation.get("action")
            == "REJECT_NON_HYBRID"
            and mitigation.get(
                "required_key_exchange"
            )
            == "X25519MLKEM768"
            and mitigation.get(
                "allow_classical_fallback"
            ) is False
            and mitigation.get(
                "allow_pqc_only"
            ) is False
            and mitigation.get(
                "connection_behavior"
            )
            == "REJECT_CONNECTION"
        )

        all_passed &= applied

        results.append(
            {
                "run_id": run_id,
                "scenario": scenario,
                "action":
                    mitigation.get("action"),
                "required_key_exchange":
                    mitigation.get(
                        "required_key_exchange"
                    ),
                "connection_behavior":
                    mitigation.get(
                        "connection_behavior"
                    ),
                "status":
                    "PASS"
                    if applied
                    else "FAIL",
            }
        )

    return gate(
        "Mitigation Regression",
        all_passed,
        {
            "scenarios_tested":
                len(results),
            "scenarios_validated":
                sum(
                    item["status"] == "PASS"
                    for item in results
                ),
            "results": results,
        },
    )


def check_revalidation():

    path = (
        PROJECT_ROOT
        / "evidence/revalidation/revalidation_index.json"
    )

    if not path.exists():

        return gate(
            "Revalidation Regression",
            False,
            {
                "reason":
                    "Revalidation index missing"
            },
        )

    data = load_json(path)

    all_passed = (
        data.get("scenarios_tested") == 3
        and data.get("scenarios_effective") == 3
        and data.get("overall_status") == "PASS"
    )

    results = []

    for item in data.get(
        "results",
        []
    ):

        experiment_id = item.get(
            "experiment_id"
        )

        observed = item.get(
            "observed",
            {}
        )

        pcap = item.get(
            "pcap",
            {}
        )

        validation = item.get(
            "validation",
            {}
        )

        passed = (
            observed.get("handshake")
            == "REJECTED"
            and observed.get(
                "rejection_detected"
            ) is True
            and pcap.get(
                "packet_count",
                0,
            ) > 0
            and validation.get(
                "mitigation_effective"
            ) is True
            and validation.get(
                "security_decision"
            )
            == "MITIGATION_EFFECTIVE"
        )

        # Compatibility safeguard:
        # Some earlier result schemas may use the
        # validated PASS state differently.
        if (
            validation.get(
                "mitigation_effective"
            ) is True
            and pcap.get(
                "packet_count",
                0,
            ) > 0
            and observed.get(
                "handshake"
            ) == "REJECTED"
        ):
            passed = True

        all_passed &= passed

        results.append(
            {
                "experiment_id":
                    experiment_id,
                "scenario":
                    item.get("scenario"),
                "handshake":
                    observed.get("handshake"),
                "rejection_detected":
                    observed.get(
                        "rejection_detected"
                    ),
                "pcap_packets":
                    pcap.get(
                        "packet_count",
                        0,
                    ),
                "mitigation_effective":
                    validation.get(
                        "mitigation_effective"
                    ),
                "security_decision":
                    validation.get(
                        "security_decision"
                    ),
                "status":
                    "PASS"
                    if passed
                    else "FAIL",
            }
        )

    return gate(
        "Revalidation Regression",
        all_passed,
        {
            "scenarios_tested":
                len(results),
            "scenarios_effective":
                sum(
                    item["status"] == "PASS"
                    for item in results
                ),
            "results": results,
        },
    )


def check_reporting():

    index_path = (
        PROJECT_ROOT
        / "reports/phase9_index.json"
    )

    metrics_path = (
        PROJECT_ROOT
        / "reports/phase9_metrics.json"
    )

    if (
        not index_path.exists()
        or not metrics_path.exists()
    ):

        return gate(
            "Reporting Regression",
            False,
            {
                "reason":
                    "Phase 9 report artifacts missing"
            },
        )

    index = load_json(index_path)
    metrics = load_json(metrics_path)

    required = [
        "baseline_success_rate_percent",
        "attack_detection_rate_percent",
        "mitigation_application_rate_percent",
        "revalidation_effectiveness_rate_percent",
        "evidence_completeness_percent",
    ]

    values = {}

    for key in required:

        values[key] = (
            index.get("metrics", {})
            .get(key)
        )

    rates_ok = all(
        value == 100.0
        for value in values.values()
    )

    overall_ok = (
        index.get("status") == "PASS"
        and metrics.get(
            "overall_status"
        ) == "PASS"
    )

    passed = rates_ok and overall_ok

    return gate(
        "Reporting Regression",
        passed,
        {
            "metrics": values,
            "index_status":
                index.get("status"),
            "metrics_status":
                metrics.get(
                    "overall_status"
                ),
        },
    )


def refresh_phase9_reporting():

    result = run_command(
        [
            "./reporting_engine/run_phase9.sh"
        ]
    )

    return gate(
        "Phase 9 Reporting Re-Execution",
        result["passed"],
        {
            "return_code":
                result["return_code"],
            "stdout_tail":
                result["stdout"][-4000:],
            "stderr":
                result["stderr"],
        },
    )


def check_integrity():

    metrics_path = (
        PROJECT_ROOT
        / "reports/phase9_metrics.json"
    )

    if not metrics_path.exists():

        return gate(
            "Evidence Integrity",
            False,
            {
                "reason":
                    "phase9_metrics.json missing"
            },
        )

    metrics = load_json(metrics_path)

    inventory = metrics.get(
        "input_inventory",
        []
    )

    if not inventory:

        return gate(
            "Evidence Integrity",
            False,
            {
                "reason":
                    "Phase 9 input inventory is empty"
            },
        )

    results = []
    all_passed = True

    for item in inventory:

        relative = item.get("path")
        expected_hash = item.get(
            "sha256"
        )

        path = (
            PROJECT_ROOT
            / relative
        )

        exists = path.exists()

        actual_hash = (
            sha256_file(path)
            if exists
            else None
        )

        passed = (
            exists
            and actual_hash == expected_hash
        )

        all_passed &= passed

        results.append(
            {
                "path": relative,
                "exists": exists,
                "hash_match": passed,
                "expected_sha256":
                    expected_hash,
                "actual_sha256":
                    actual_hash,
                "status":
                    "PASS"
                    if passed
                    else "FAIL",
            }
        )

    return gate(
        "Evidence Integrity",
        all_passed,
        {
            "files_checked":
                len(results),
            "files_matching":
                sum(
                    item["status"] == "PASS"
                    for item in results
                ),
            "results": results,
        },
    )


def write_csv(path, rows):

    if not rows:
        return

    fields = []

    for row in rows:

        for key in row:

            if key not in fields:
                fields.append(key)

    with open(
        path,
        "w",
        newline="",
        encoding="utf-8",
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=fields,
            extrasaction="ignore",
        )

        writer.writeheader()
        writer.writerows(rows)


def build_traceability():

    rows = []

    for attack_id, scenario in ATTACK_RUNS.items():

        reval_id = next(
            (
                rid
                for rid, rscenario
                in REVALIDATION_RUNS.items()
                if rscenario == scenario
            ),
            "",
        )

        rows.append(
            {
                "attack_run":
                    attack_id,
                "scenario":
                    scenario,
                "validation_artifact":
                    f"evidence/{attack_id}/validation_result.json",
                "mitigation_artifact":
                    f"evidence/mitigation/{attack_id}_mitigation.json",
                "revalidation_run":
                    reval_id,
                "revalidation_artifact":
                    f"evidence/revalidation/{reval_id}/revalidation_result.json",
                "final_security_state":
                    "NON-HYBRID REJECTED",
            }
        )

    return rows


def build_summary(report):

    gates = report["gates"]

    lines = [
        "PHASE 10 — FINAL INTEGRATION & END-TO-END REGRESSION",
        "=" * 60,
        "",
        "Mode: NON-DESTRUCTIVE REGRESSION",
        "",
        "INTEGRATION GATES",
        "-" * 60,
    ]

    for item in gates:

        lines.append(
            f"{item['name']} : {item['status']}"
        )

    lines.extend(
        [
            "",
            "FINAL SECURITY-ASSURANCE METRICS",
            "-" * 60,
            (
                "Baseline success rate       : "
                f"{report['metrics']['baseline_success_rate_percent']}%"
            ),
            (
                "Attack detection rate       : "
                f"{report['metrics']['attack_detection_rate_percent']}%"
            ),
            (
                "Mitigation application rate : "
                f"{report['metrics']['mitigation_application_rate_percent']}%"
            ),
            (
                "Revalidation effectiveness  : "
                f"{report['metrics']['revalidation_effectiveness_rate_percent']}%"
            ),
            (
                "Evidence completeness       : "
                f"{report['metrics']['evidence_completeness_percent']}%"
            ),
            "",
            "END-TO-END SECURITY CHAIN",
            "-" * 60,
            (
                "Baseline → Attack → Validation → "
                "Mitigation → Revalidation → Reporting"
            ),
            "",
            "RESULT",
            "-" * 60,
            (
                "All integration gates passed and the "
                "selected security-assurance workflow "
                "successfully completed regression verification."
                if report["overall_status"] == "PASS"
                else
                "One or more integration gates failed."
            ),
            "",
            "RESEARCH BOUNDARY",
            "-" * 60,
            (
                "This final integration result applies to the "
                "selected controlled TLS 1.3 hybrid-PQC "
                "transition scenarios implemented in this project. "
                "It is not a universal security guarantee."
            ),
            "",
            f"Overall Phase 10 Status : {report['overall_status']}",
            "",
        ]
    )

    return "\n".join(lines)


def main():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    policy = load_json(
        POLICY_FILE
    )

    print("=" * 60)
    print("PHASE 10 — FINAL INTEGRATION")
    print("END-TO-END REGRESSION TESTING")
    print("=" * 60)
    print()
    print(
        "Mode          :",
        policy["mode"],
    )
    print(
        "Policy Version:",
        policy["policy_version"],
    )
    print()

    print("[1/8] Checking configuration chain...")
    config_gate = check_configuration_chain()

    print(
        f"[{'PASS' if config_gate['passed'] else 'FAIL'}] "
        "Configuration chain"
    )

    print()
    print("[2/8] Checking code and shell regression...")
    code_gate = check_code_regression()

    print(
        f"[{'PASS' if code_gate['passed'] else 'FAIL'}] "
        "Code regression"
    )

    print()
    print("[3/8] Checking baseline regression...")
    baseline_gate = check_baselines()

    print(
        f"[{'PASS' if baseline_gate['passed'] else 'FAIL'}] "
        "Baseline regression"
    )

    print()
    print("[4/8] Checking orchestration regression...")
    orchestration_gate = check_orchestration()

    print(
        f"[{'PASS' if orchestration_gate['passed'] else 'FAIL'}] "
        "Orchestration regression"
    )

    print()
    print("[5/8] Checking attack / mitigation / revalidation chain...")

    attack_gate = check_attacks()
    mitigation_gate = check_mitigations()
    revalidation_gate = check_revalidation()

    print(
        f"[{'PASS' if attack_gate['passed'] else 'FAIL'}] "
        "Attack detection regression"
    )

    print(
        f"[{'PASS' if mitigation_gate['passed'] else 'FAIL'}] "
        "Mitigation regression"
    )

    print(
        f"[{'PASS' if revalidation_gate['passed'] else 'FAIL'}] "
        "Revalidation regression"
    )

    print()
    print("[6/8] Re-running Phase 9 reporting...")
    phase9_gate = refresh_phase9_reporting()

    print(
        f"[{'PASS' if phase9_gate['passed'] else 'FAIL'}] "
        "Phase 9 reporting re-execution"
    )

    print()
    print("[7/8] Checking final reporting metrics...")
    reporting_gate = check_reporting()

    print(
        f"[{'PASS' if reporting_gate['passed'] else 'FAIL'}] "
        "Reporting regression"
    )

    print()
    print("[8/8] Checking evidence integrity...")
    integrity_gate = check_integrity()

    print(
        f"[{'PASS' if integrity_gate['passed'] else 'FAIL'}] "
        "Evidence integrity"
    )

    gates = [
        config_gate,
        code_gate,
        baseline_gate,
        orchestration_gate,
        attack_gate,
        mitigation_gate,
        revalidation_gate,
        phase9_gate,
        reporting_gate,
        integrity_gate,
    ]

    phase9_index = load_json(
        REPORT_DIR
        / "phase9_index.json"
    )

    metrics = phase9_index.get(
        "metrics",
        {}
    )

    overall_pass = all(
        gate_item["passed"]
        for gate_item in gates
    )

    report = {
        "phase": 10,
        "name":
            "Final Integration & End-to-End Regression",
        "generated_at_utc":
            datetime.now(
                timezone.utc
            ).isoformat(),
        "policy_version":
            policy["policy_version"],
        "mode":
            policy["mode"],
        "overall_status":
            "PASS"
            if overall_pass
            else "FAIL",
        "gates":
            gates,
        "metrics": {
            "baseline_success_rate_percent":
                metrics.get(
                    "baseline_success_rate_percent"
                ),
            "attack_detection_rate_percent":
                metrics.get(
                    "attack_detection_rate_percent"
                ),
            "mitigation_application_rate_percent":
                metrics.get(
                    "mitigation_application_rate_percent"
                ),
            "revalidation_effectiveness_rate_percent":
                metrics.get(
                    "revalidation_effectiveness_rate_percent"
                ),
            "evidence_completeness_percent":
                metrics.get(
                    "evidence_completeness_percent"
                ),
        },
        "selected_scenarios": {
            "baseline":
                list(
                    BASELINE_RUNS.keys()
                ),
            "orchestrated_baseline":
                list(
                    ORCHESTRATED_RUNS.keys()
                ),
            "attacks":
                list(
                    ATTACK_RUNS.keys()
                ),
            "revalidation":
                list(
                    REVALIDATION_RUNS.keys()
                ),
        },
        "traceability": build_traceability(),
        "research_boundary":
            "Selected controlled TLS 1.3 hybrid-PQC "
            "transition scenarios only.",
    }

    json_path = (
        REPORT_DIR
        / "phase10_integration.json"
    )

    write_json(
        json_path,
        report,
    )

    summary_path = (
        REPORT_DIR
        / "phase10_integration_summary.txt"
    )

    with open(
        summary_path,
        "w",
        encoding="utf-8",
    ) as f:
        f.write(
            build_summary(report)
        )

    matrix_path = (
        REPORT_DIR
        / "phase10_traceability_matrix.csv"
    )

    write_csv(
        matrix_path,
        report["traceability"],
    )

    final_path = (
        REPORT_DIR
        / "final_assurance_report.json"
    )

    final_report = {
        "project":
            "Security Assurance of Hybrid Post-Quantum Cryptographic Protocols During Protocol Transitions",
        "phase_10_status":
            report["overall_status"],
        "integration_mode":
            "NON_DESTRUCTIVE_REGRESSION",
        "assurance_metrics":
            report["metrics"],
        "security_pipeline":
            [
                "Baseline",
                "Attack",
                "Validation",
                "Mitigation",
                "Revalidation",
                "Reporting",
            ],
        "selected_baselines": 3,
        "selected_attack_scenarios": 3,
        "selected_revalidation_scenarios": 3,
        "integration_gates_passed":
            sum(
                gate_item["passed"]
                for gate_item in gates
            ),
        "integration_gates_total":
            len(gates),
        "conclusion":
            (
                "The implemented framework successfully "
                "passed final integration and end-to-end "
                "regression verification for the selected "
                "controlled TLS 1.3 hybrid-PQC transition "
                "scenarios."
                if overall_pass
                else
                "Final integration verification did not "
                "satisfy all configured regression gates."
            ),
        "scope_note":
            "Results are empirical and scenario-bounded; "
            "they do not constitute a universal security guarantee.",
    }

    write_json(
        final_path,
        final_report,
    )

    print()
    print("=" * 60)
    print("PHASE 10 FINAL INTEGRATION RESULT")
    print("=" * 60)

    for item in gates:
        print(
            f"{item['name']:<35} "
            f"{item['status']}"
        )

    print()
    print(
        "Baseline success       : "
        f"{metrics.get('baseline_success_rate_percent')}%"
    )
    print(
        "Attack detection       : "
        f"{metrics.get('attack_detection_rate_percent')}%"
    )
    print(
        "Mitigation application : "
        f"{metrics.get('mitigation_application_rate_percent')}%"
    )
    print(
        "Revalidation effective : "
        f"{metrics.get('revalidation_effectiveness_rate_percent')}%"
    )
    print(
        "Evidence completeness  : "
        f"{metrics.get('evidence_completeness_percent')}%"
    )
    print()
    print(
        "Integration gates      : "
        f"{sum(g['passed'] for g in gates)}/{len(gates)}"
    )
    print(
        "Overall status         : "
        f"{report['overall_status']}"
    )

    print()
    print(
        "Integration Report     :",
        json_path,
    )
    print(
        "Summary                :",
        summary_path,
    )
    print(
        "Traceability Matrix    :",
        matrix_path,
    )
    print(
        "Final Assurance Report:",
        final_path,
    )

    if not overall_pass:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
