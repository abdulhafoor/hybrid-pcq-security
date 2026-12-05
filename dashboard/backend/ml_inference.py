from pathlib import Path
from functools import lru_cache
import math

import joblib
import pandas as pd


ROOT = Path(__file__).resolve().parents[2]

MODEL_PATH = (
    ROOT
    / "Phase11_ML"
    / "models"
    / "best_model_feature_set_C.joblib"
)

EXPECTED_FEATURES = [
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
    "e8_proto_context_TLSv1.3",
]


@lru_cache(maxsize=1)
def load_model():
    if not MODEL_PATH.is_file():
        raise FileNotFoundError(
            f"ML model not found: {MODEL_PATH}"
        )

    model = joblib.load(MODEL_PATH)

    if list(model.feature_names_in_) != EXPECTED_FEATURES:
        raise RuntimeError(
            "Model feature schema does not match Feature Set C"
        )

    return model


def predict_anomaly(features: dict):
    if not isinstance(features, dict):
        raise ValueError("Features must be a JSON object")

    missing = [
        name for name in EXPECTED_FEATURES
        if name not in features
    ]

    extra = [
        name for name in features
        if name not in EXPECTED_FEATURES
    ]

    if missing:
        raise ValueError(
            f"Missing required features: {missing}"
        )

    if extra:
        raise ValueError(
            f"Unexpected features: {extra}"
        )

    values = {}

    for name in EXPECTED_FEATURES:
        value = features[name]

        if isinstance(value, bool) or not isinstance(
            value, (int, float)
        ):
            raise ValueError(
                f"{name} must be numeric"
            )

        if not math.isfinite(value):
            raise ValueError(
                f"{name} must be finite"
            )

        values[name] = float(value)

    model = load_model()

    frame = pd.DataFrame(
        [values],
        columns=EXPECTED_FEATURES
    )

    prediction = int(model.predict(frame)[0])
    probabilities = model.predict_proba(frame)[0]

    anomaly_index = list(model.classes_).index(1)
    anomaly_probability = float(
        probabilities[anomaly_index]
    )

    return {
        "model": "Gradient Boosting",
        "feature_set": "C",
        "feature_count": len(EXPECTED_FEATURES),
        "prediction": prediction,
        "classification": (
            "ANOMALY" if prediction == 1 else "NORMAL"
        ),
        "anomaly_probability": anomaly_probability,
        "model_status": "AVAILABLE",
        "inference_scope": "SUPPLIED_FEATURE_VECTOR",
        "live_traffic_detection": False,
        "policy_authority": "DETERMINISTIC_ENGINE",
    }
