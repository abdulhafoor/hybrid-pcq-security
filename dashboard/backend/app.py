import csv
import hashlib
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware


ROOT = Path(__file__).resolve().parents[2]

PHASE9_METRICS = ROOT / "reports/phase9_metrics.json"
PHASE9_INDEX = ROOT / "reports/phase9_index.json"
PHASE9_RESULTS = ROOT / "reports/phase9_results.csv"

PHASE13_REPORT = ROOT / "reports/phase13/phase13_final_report.json"
PHASE13_INVENTORY = ROOT / "reports/phase13/phase13_integrity_inventory.json"

PHASE12_DIR = ROOT / "evidence/phase12"
PHASE13_SESSIONS = ROOT / "evidence/phase13/sessions"


app = FastAPI(
    title="Hybrid-PQC Security Assurance API",
    description="Read-only API for project experiment evidence and reports.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise HTTPException(status_code=404, detail=f"Evidence file not found: {path.relative_to(ROOT)}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise HTTPException(status_code=500, detail=f"Could not read {path.name}: {exc}")


def read_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise HTTPException(status_code=404, detail=f"Evidence file not found: {path.relative_to(ROOT)}")
    try:
        with path.open("r", newline="", encoding="utf-8-sig") as handle:
            return list(csv.DictReader(handle))
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Could not read {path.name}: {exc}")


def latest_phase12_dir() -> Path:
    if not PHASE12_DIR.is_dir():
        raise HTTPException(status_code=404, detail="Phase 12 evidence directory not found")
    candidates = sorted(
        [p for p in PHASE12_DIR.iterdir() if p.is_dir() and (p / "phase12_summary.csv").is_file()],
        key=lambda p: p.name,
    )
    if not candidates:
        raise HTTPException(status_code=404, detail="No Phase 12 summary found")
    return candidates[-1]


def latest_phase13_session() -> Path:
    if not PHASE13_SESSIONS.is_dir():
        raise HTTPException(status_code=404, detail="Phase 13 sessions directory not found")
    candidates = sorted(
        [p for p in PHASE13_SESSIONS.iterdir() if p.is_dir() and (p / "benchmark_summary.json").is_file()],
        key=lambda p: p.name,
    )
    if not candidates:
        raise HTTPException(status_code=404, detail="No Phase 13 benchmark session found")
    return candidates[-1]


def phase12_records() -> list[dict[str, str]]:
    folder = latest_phase12_dir()
    return read_csv(folder / "phase12_summary.csv")


def safe_inventory_path(relative_path: str) -> Path | None:
    candidate = (ROOT / relative_path).resolve()
    try:
        candidate.relative_to(ROOT.resolve())
    except ValueError:
        return None
    return candidate


@app.get("/")
def root():
    return {
        "name": "Hybrid-PQC Security Assurance API",
        "status": "online",
        "mode": "read-only historical evidence",
        "docs": "/docs",
    }


@app.get("/api/health")
def health():
    """Evidence-driven operational health checks."""

    ml_dir = ROOT / "Phase11_ML"
    ml_diagnostics_path = (
        ROOT / "dashboard/backend/data/phase11_ml_model_diagnostics.json"
    )

    phase12_available = False
    phase12_session = None
    phase12_records_count = 0

    try:
        phase12_folder = latest_phase12_dir()
        phase12_summary = phase12_folder / "phase12_summary.csv"

        if phase12_summary.is_file():
            phase12_records_count = len(read_csv(phase12_summary))
            phase12_available = phase12_records_count > 0
            phase12_session = phase12_folder.name
    except HTTPException:
        pass

    checks = {
        "phase9": {
            "available": PHASE9_METRICS.is_file() and PHASE9_RESULTS.is_file(),
            "files": [
                str(PHASE9_METRICS.relative_to(ROOT)),
                str(PHASE9_RESULTS.relative_to(ROOT)),
            ],
        },
        "phase11": {
            "available": (
                ml_diagnostics_path.is_file()
                and (ml_dir / "results/experiment_summary.json").is_file()
                and (ml_dir / "results/selected_models_test_results.csv").is_file()
            ),
            "files": [
                "dashboard/backend/data/phase11_ml_model_diagnostics.json",
                "Phase11_ML/results/experiment_summary.json",
                "Phase11_ML/results/selected_models_test_results.csv",
            ],
        },
        "phase12": {
            "available": phase12_available,
            "session": phase12_session,
            "records": phase12_records_count,
            "path": (
                str((PHASE12_DIR / phase12_session / "phase12_summary.csv").relative_to(ROOT))
                if phase12_session else None
            ),
        },
        "phase13": {
            "available": PHASE13_REPORT.is_file() and PHASE13_INVENTORY.is_file(),
            "files": [
                str(PHASE13_REPORT.relative_to(ROOT)),
                str(PHASE13_INVENTORY.relative_to(ROOT)),
            ],
        },
    }

    # Model loading is a separate diagnostic from evidence-file availability.
    model_diagnostics = {
        "available": False,
        "loaded": 0,
        "total": 0,
        "primary_model": None,
        "status": "UNAVAILABLE",
    }

    if ml_diagnostics_path.is_file():
        try:
            diagnostics = read_json(ml_diagnostics_path)
            models = diagnostics.get("models", [])
            loaded = sum(
                model.get("load_status") == "SUCCESS"
                for model in models
            )

            model_diagnostics = {
                "available": bool(models),
                "loaded": loaded,
                "total": len(models),
                "primary_model": diagnostics.get("primary_model"),
                "status": (
                    "SUCCESS"
                    if models and loaded == len(models)
                    else "PARTIAL" if loaded else "FAILED"
                ),
            }
        except (HTTPException, AttributeError):
            model_diagnostics["status"] = "ERROR"

    evidence_healthy = all(
        item["available"] for item in checks.values()
    )

    return {
        "status": "healthy" if evidence_healthy else "degraded",
        "mode": "read-only historical evidence",
        "checks": checks,
        "ml_models": model_diagnostics,
        "runtime": {
            "feature_extraction": "NOT_INTEGRATED",
            "live_inference": "NOT_CONNECTED",
            "policy_engine": "DETERMINISTIC",
            "ml_override_authority": "NONE",
        },
    }


@app.get("/api/overview")
def overview():
    phase9 = read_json(PHASE9_METRICS)
    phase9_index = read_json(PHASE9_INDEX)
    phase13 = read_json(PHASE13_REPORT)
    inventory = read_json(PHASE13_INVENTORY)
    p12 = phase12_records()

    decisions = [row.get("final_security_decision", "") for row in p12]

    return {
        "data_mode": "historical",
        "phase9": {
            "generated_at_utc": phase9.get("generated_at_utc"),
            "status": phase9_index.get("status"),
            "metrics": phase9_index.get("metrics", {}),
        },
        "phase12": {
            "session": latest_phase12_dir().name,
            "records": len(p12),
            "assurance_pass": decisions.count("ASSURANCE_PASS"),
            "policy_violations": decisions.count("POLICY_VIOLATION_CONFIRMED"),
            "mitigation_effective": decisions.count("MITIGATION_EFFECTIVE"),
            "ml_status": sorted(set(row.get("ml_status", "UNKNOWN") for row in p12)),
        },
        "phase13": {
            "generated_at_utc": phase13.get("generated_at_utc"),
            "measurement_attempts": phase13.get("benchmark", {}).get("measurement_attempts"),
            "validated_successes": phase13.get("benchmark", {}).get("validated_successes"),
            "failed_or_unvalidated": phase13.get("benchmark", {}).get("failed_or_unvalidated_attempts"),
        },
        "integrity_inventory": {
            "algorithm": inventory.get("algorithm"),
            "files_hashed": inventory.get("files_hashed"),
            "generated_at": inventory.get("generated_at"),
            "verification_performed_by_api": False,
        },
    }


@app.get("/api/benchmarks")
def benchmarks():
    report = read_json(PHASE13_REPORT)
    session = latest_phase13_session()
    summary = read_json(session / "benchmark_summary.json")
    benchmark = report.get("benchmark", {})
    by_mode = summary.get("by_mode", {})

    modes = []
    for mode in ("classical", "pqc", "hybrid"):
        details = by_mode.get(mode, {})
        latency = details.get("client_elapsed_ms_successful_runs", {})
        pcap = details.get("pcap_size_bytes_successful_runs", {})
        packets = details.get("pcap_packet_count_successful_runs", {})

        modes.append({
            "mode": mode,
            "attempts": details.get("attempts"),
            "validated_successes": details.get("validated_successes"),
            "mean_latency_ms": latency.get("mean"),
            "median_latency_ms": latency.get("median"),
            "std_dev_latency_ms": latency.get("std_dev"),
            "p95_latency_ms": latency.get("p95"),
            "max_latency_ms": latency.get("max"),
            "mean_pcap_bytes": pcap.get("mean"),
            "median_pcap_bytes": pcap.get("median"),
            "mean_packet_count": packets.get("mean"),
        })

    return {
        "session": session.name,
        "generated_at_utc": summary.get("generated_at_utc"),
        "measurement_attempts": benchmark.get("measurement_attempts"),
        "validated_successes": benchmark.get("validated_successes"),
        "latency_scope": benchmark.get("latency_scope"),
        "modes": modes,
        "statistical_analysis": report.get("statistical_analysis", {}),
        "temporal_drift": report.get("temporal_drift", {}),
    }


@app.get("/api/experiments")
def experiments():
    return {
        "phase9": read_csv(PHASE9_RESULTS),
        "phase12": phase12_records(),
        "phase12_session": latest_phase12_dir().name,
    }


@app.get("/api/assurance")
def assurance():
    phase9 = read_json(PHASE9_METRICS)
    p12 = phase12_records()

    return {
        "phase9": {
            "baseline": phase9.get("baseline", {}),
            "attacks": phase9.get("attacks", {}),
            "mitigation": phase9.get("mitigation", {}),
            "revalidation": phase9.get("revalidation", {}),
            "evidence": phase9.get("evidence", {}),
            "overall_status": phase9.get("overall_status"),
        },
        "phase12": {
            "session": latest_phase12_dir().name,
            "records": p12,
            "ml_status": "ML_UNAVAILABLE",
            "ml_note": "The current evidence does not establish a verified runtime feature-extraction and inference path.",
        },
    }


@app.get("/api/evidence")
def evidence():
    inventory = read_json(PHASE13_INVENTORY)
    files = inventory.get("files", [])

    return {
        "algorithm": inventory.get("algorithm"),
        "generated_at": inventory.get("generated_at"),
        "files_hashed": inventory.get("files_hashed"),
        "inventory_entries": len(files),
        "verification_performed": False,
        "note": "This endpoint reports the recorded inventory. Use /api/evidence/verify to recompute SHA-256 hashes.",
        "files": files,
    }


@app.get("/api/evidence/verify")
def verify_evidence():
    inventory = read_json(PHASE13_INVENTORY)
    files = inventory.get("files", [])

    verified = []
    missing = []
    mismatches = []
    unsafe = []

    for entry in files:
        relative_path = entry.get("path", "")
        expected_hash = entry.get("sha256", "")
        path = safe_inventory_path(relative_path)

        if path is None:
            unsafe.append(relative_path)
            continue

        if not path.is_file():
            missing.append(relative_path)
            continue

        digest = hashlib.sha256()
        try:
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError:
            missing.append(relative_path)
            continue

        actual_hash = digest.hexdigest()
        if actual_hash == expected_hash:
            verified.append(relative_path)
        else:
            mismatches.append({
                "path": relative_path,
                "expected_sha256": expected_hash,
                "actual_sha256": actual_hash,
            })

    return {
        "algorithm": inventory.get("algorithm"),
        "inventory_entries": len(files),
        "verified": len(verified),
        "missing": len(missing),
        "mismatches": len(mismatches),
        "unsafe_paths_skipped": len(unsafe),
        "missing_files": missing,
        "mismatched_files": mismatches,
        "unsafe_paths": unsafe,
    }


@app.get("/api/reports")
def reports():
    candidates = [
        ROOT / "reports/phase9_metrics.json",
        ROOT / "reports/phase9_index.json",
        ROOT / "reports/phase9_results.csv",
        ROOT / "reports/phase9_summary.txt",
        ROOT / "reports/phase9_transition_matrix.csv",
        ROOT / "reports/phase13/phase13_final_report.json",
        ROOT / "reports/phase13/phase13_final_report.md",
        ROOT / "reports/phase13/phase13_integrity_inventory.json",
    ]

    available = [
        {
            "name": path.name,
            "path": str(path.relative_to(ROOT)),
            "size_bytes": path.stat().st_size,
            "type": path.suffix.lstrip("."),
        }
        for path in candidates if path.is_file()
    ]

    return {"count": len(available), "reports": available}


REPORT_ALLOWLIST = [
    ROOT / "reports/phase9_metrics.json",
    ROOT / "reports/phase9_index.json",
    ROOT / "reports/phase9_results.csv",
    ROOT / "reports/phase9_summary.txt",
    ROOT / "reports/phase9_transition_matrix.csv",
    ROOT / "reports/phase13/phase13_final_report.json",
    ROOT / "reports/phase13/phase13_final_report.md",
    ROOT / "reports/phase13/phase13_integrity_inventory.json",
]


def get_allowed_report(relative_path: str) -> Path:
    for candidate in REPORT_ALLOWLIST:
        if candidate.is_file() and candidate.relative_to(ROOT).as_posix() == relative_path:
            return candidate
    raise HTTPException(status_code=404, detail="Report not found or not permitted")


@app.get("/api/reports/preview")
def preview_report(path: str = Query(...)):
    report = get_allowed_report(path)

    if report.stat().st_size > 1_000_000:
        raise HTTPException(status_code=413, detail="Report too large to preview")

    try:
        content = report.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=415, detail="Unsupported text encoding")

    return {
        "name": report.name,
        "path": report.relative_to(ROOT).as_posix(),
        "type": report.suffix.lstrip("."),
        "size_bytes": report.stat().st_size,
        "content": content,
    }


@app.get("/api/reports/download")
def download_report(path: str = Query(...)):
    report = get_allowed_report(path)
    return FileResponse(
        path=report,
        filename=report.name,
        media_type="application/octet-stream",
    )


@app.get("/api/evidence/entries")
def evidence_entries(
    q: str = Query("", max_length=300),
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
):
    inventory = read_json(PHASE13_INVENTORY)
    files = inventory.get("files", [])

    if not isinstance(files, list):
        raise HTTPException(status_code=500, detail="Invalid inventory format")

    filtered = [
        item for item in files
        if q.lower() in item.get("path", "").lower()
    ] if q else files

    return {
        "total": len(filtered),
        "offset": offset,
        "limit": limit,
        "entries": filtered[offset:offset + limit],
    }


@app.get("/api/evidence/inspect")
def inspect_evidence(path: str = Query(..., min_length=1, max_length=1000)):
    inventory = read_json(PHASE13_INVENTORY)
    files = inventory.get("files", [])

    matches = [
        item for item in files
        if item.get("path") == path
    ]

    if len(matches) != 1:
        raise HTTPException(
            status_code=404,
            detail="Evidence file not found in the inventory"
        )

    entry = matches[0]
    file_path = safe_inventory_path(path)

    if file_path is None:
        raise HTTPException(status_code=400, detail="Unsafe evidence path")

    if not file_path.is_file():
        return {
            "path": path,
            "status": "MISSING",
            "expected_sha256": entry.get("sha256"),
            "actual_sha256": None,
            "expected_size_bytes": entry.get("size_bytes"),
            "actual_size_bytes": None,
            "verified": False,
        }

    digest = hashlib.sha256()

    try:
        with file_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"File read failed: {exc}")

    actual_hash = digest.hexdigest()
    actual_size = file_path.stat().st_size
    hash_matches = actual_hash == entry.get("sha256")
    size_matches = actual_size == entry.get("size_bytes")

    if hash_matches and size_matches:
        status = "VERIFIED"
    else:
        status = "MISMATCH"

    return {
        "path": path,
        "status": status,
        "algorithm": inventory.get("algorithm", "SHA-256"),
        "expected_sha256": entry.get("sha256"),
        "actual_sha256": actual_hash,
        "expected_size_bytes": entry.get("size_bytes"),
        "actual_size_bytes": actual_size,
        "hash_matches": hash_matches,
        "size_matches": size_matches,
        "verified": hash_matches and size_matches,
    }


# Phase 11 ML research results — read-only endpoint
@app.get("/api/ml")
def ml_assurance():
    ml_dir = ROOT / "Phase11_ML"
    data_dir = ROOT / "dashboard/backend/data"

    diagnostics = read_json(
        data_dir / "phase11_ml_model_diagnostics.json"
    )

    summary = read_json(
        ml_dir / "results/experiment_summary.json"
    )

    selected_results = read_csv(
        ml_dir / "results/selected_models_test_results.csv"
    )

    validation_comparison = read_csv(
        ml_dir / "results/validation_model_comparison.csv"
    )

    threshold_results = read_csv(
        ml_dir / "results/validation_selected_threshold_results.csv"
    )

    cv_metrics = read_csv(
        ml_dir / "results/scenario_group_cv_metrics.csv"
    )

    traffic_ablation_path = (
        ml_dir / "reports/Experiment_Without_Traffic_Volume.txt"
    )

    try:
        traffic_ablation = traffic_ablation_path.read_text(
            encoding="utf-8"
        )
    except OSError:
        traffic_ablation = "Ablation report unavailable"

    return {
        "research_status": "AVAILABLE",
        "research_phase": "Phase 11",
        "primary_model": diagnostics.get("primary_model"),
        "model_loading": diagnostics.get("model_loading"),
        "models": diagnostics.get("models", []),
        "feature_importance": diagnostics.get(
            "feature_importance", []
        ),
        "feature_importance_status": diagnostics.get(
            "feature_importance_status", "AVAILABLE"
        ),
        "experiment_summary": summary,
        "selected_model_test_results": selected_results,
        "validation_model_comparison": validation_comparison,
        "threshold_results": threshold_results,
        "scenario_group_cv": cv_metrics,
        "ablation": {
            "without_traffic_volume": traffic_ablation
        },
        "runtime": {
            "status": "ML_UNAVAILABLE",
            "model_artifacts_loadable": True,
            "feature_extraction": "NOT_INTEGRATED",
            "live_inference": "NOT_CONNECTED",
            "note": (
                "Offline research results and model loading are verified. "
                "Live TLS feature extraction and inference are not yet "
                "integrated or validated."
            )
        }
    }


# Phase 14 — ML inference API
from pydantic import BaseModel
from dashboard.backend.ml_inference import predict_anomaly


class MLPredictionRequest(BaseModel):
    features: dict[str, float]


@app.post("/api/ml/predict")
def ml_predict(request: MLPredictionRequest):
    try:
        result = predict_anomaly(request.features)
        return {
            "status": "SUCCESS",
            "result": result,
        }

    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    except (FileNotFoundError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"ML inference failed: {type(exc).__name__}: {exc}"
        )
