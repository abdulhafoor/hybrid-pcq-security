
import json
import time
import joblib
import pandas as pd
import numpy as np

from pathlib import Path

from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler

from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.ensemble import GradientBoostingClassifier

from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix
)

# --------------------------------------------------
# 1. PROJECT PATHS
# --------------------------------------------------

ROOT = Path(__file__).resolve().parents[2]

DATA = ROOT / "Dataset" / "Scenario_Split"
RESULTS = ROOT / "Phase11_ML" / "results"
MODELS_DIR = ROOT / "Phase11_ML" / "models"

RESULTS.mkdir(parents=True, exist_ok=True)
MODELS_DIR.mkdir(parents=True, exist_ok=True)

# --------------------------------------------------
# 2. FEATURE CONFIGURATIONS
# --------------------------------------------------

datasets = {
    "A": "HybridPQC_A_full_baseline_SCENARIO_SPLIT.csv",
    "B": "HybridPQC_B_without_connection_outcome_SCENARIO_SPLIT.csv",
    "C": "HybridPQC_C_conservative_behaviour_SCENARIO_SPLIT.csv"
}

metadata = [
    "ID",
    "label",
    "split",
    "taxonomy",
    "scenario_group",
    "scenario_id"
]

# --------------------------------------------------
# 3. MACHINE LEARNING MODELS
# --------------------------------------------------

models = {
    "Logistic_Regression": LogisticRegression(
        max_iter=2000,
        class_weight="balanced",
        random_state=42
    ),

    "Random_Forest": RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    ),

    "Gradient_Boosting": GradientBoostingClassifier(
        random_state=42
    )
}

validation_results = []
test_results = []

# --------------------------------------------------
# 4. PROCESS EACH FEATURE SET
# --------------------------------------------------

for dataset_name, filename in datasets.items():

    print("\n" + "=" * 60)
    print(f"FEATURE SET {dataset_name}")
    print("=" * 60)

    df = pd.read_csv(DATA / filename)

    # Partition using the scenario-held-out split.
    train = df[df["split"] == "train"].copy()
    val = df[df["split"] == "val"].copy()
    test = df[df["split"] == "test"].copy()

    # Verify partition integrity.
    assert len(train) > 0 and len(val) > 0 and len(test) > 0

    assert set(train["scenario_group"]).isdisjoint(
        set(val["scenario_group"])
    )

    assert set(train["scenario_group"]).isdisjoint(
        set(test["scenario_group"])
    )

    assert set(val["scenario_group"]).isdisjoint(
        set(test["scenario_group"])
    )

    X_train = train.drop(columns=metadata)
    X_val = val.drop(columns=metadata)
    X_test = test.drop(columns=metadata)

    y_train = train["label"]
    y_val = val["label"]
    y_test = test["label"]

    print("Training records:", len(train))
    print("Validation records:", len(val))
    print("Testing records:", len(test))
    print("Features:", X_train.shape[1])

    # --------------------------------------------------
    # 5. TRAIN AND VALIDATE ALL MODELS
    # --------------------------------------------------

    fitted_models = {}

    for model_name, estimator in models.items():

        print(f"\nTraining {model_name}...")

        pipeline = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            ("model", estimator)
        ])

        pipeline.fit(X_train, y_train)

        val_prob = pipeline.predict_proba(X_val)[:, 1]

        val_predictions = (val_prob >= 0.5).astype(int)

        val_pr_auc = average_precision_score(
            y_val, val_prob
        )

        val_roc_auc = roc_auc_score(
            y_val, val_prob
        )

        val_f1 = f1_score(
            y_val, val_predictions,
            zero_division=0
        )

        validation_results.append({
            "Feature_Set": dataset_name,
            "Model": model_name,
            "Validation_PR_AUC": val_pr_auc,
            "Validation_ROC_AUC": val_roc_auc,
            "Validation_F1": val_f1
        })

        fitted_models[model_name] = pipeline

        print(f"Validation PR-AUC: {val_pr_auc:.4f}")
        print(f"Validation ROC-AUC: {val_roc_auc:.4f}")
        print(f"Validation F1: {val_f1:.4f}")

    # --------------------------------------------------
    # 6. SELECT BEST MODEL USING VALIDATION PR-AUC
    # --------------------------------------------------

    current_results = [
        r for r in validation_results
        if r["Feature_Set"] == dataset_name
    ]

    best_result = max(
        current_results,
        key=lambda x: x["Validation_PR_AUC"]
    )

    best_model_name = best_result["Model"]
    best_model = fitted_models[best_model_name]

    print("\nSelected model:", best_model_name)
    print(
        "Validation PR-AUC:",
        round(best_result["Validation_PR_AUC"], 4)
    )

    # --------------------------------------------------
    # 7. FINAL TEST EVALUATION
    # --------------------------------------------------

    print("\nEvaluating selected model on test data...")

    start = time.perf_counter()

    test_prob = best_model.predict_proba(X_test)[:, 1]

    inference_time = time.perf_counter() - start

    # Fixed threshold of 0.5 for this baseline experiment.
    test_predictions = (test_prob >= 0.5).astype(int)

    precision = precision_score(
        y_test, test_predictions,
        zero_division=0
    )

    recall = recall_score(
        y_test, test_predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_test, test_predictions,
        zero_division=0
    )

    roc_auc = roc_auc_score(y_test, test_prob)

    pr_auc = average_precision_score(
        y_test, test_prob
    )

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        test_predictions,
        labels=[0, 1]
    ).ravel()

    fpr = fp / (fp + tn) if (fp + tn) else 0

    test_results.append({
        "Feature_Set": dataset_name,
        "Selected_Model": best_model_name,
        "Test_Precision": precision,
        "Test_Recall": recall,
        "Test_F1": f1,
        "Test_ROC_AUC": roc_auc,
        "Test_PR_AUC": pr_auc,
        "False_Positive_Rate": fpr,
        "Inference_Time_Seconds": inference_time,
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "TP": int(tp)
    })

    # Save selected model.
    model_path = MODELS_DIR / (
        f"best_model_feature_set_{dataset_name}.joblib"
    )

    joblib.dump(best_model, model_path)

    print("\nTest results:")
    print(f"Precision: {precision:.4f}")
    print(f"Recall: {recall:.4f}")
    print(f"F1-score: {f1:.4f}")
    print(f"ROC-AUC: {roc_auc:.4f}")
    print(f"PR-AUC: {pr_auc:.4f}")
    print(f"False Positive Rate: {fpr:.4f}")
    print(f"Confusion Matrix: TN={tn}, FP={fp}, FN={fn}, TP={tp}")

# --------------------------------------------------
# 8. SAVE EXPERIMENT RESULTS
# --------------------------------------------------

validation_df = pd.DataFrame(validation_results)
test_df = pd.DataFrame(test_results)

validation_df.to_csv(
    RESULTS / "validation_model_comparison.csv",
    index=False
)

test_df.to_csv(
    RESULTS / "selected_models_test_results.csv",
    index=False
)

summary = {
    "experiment": "Hybrid PQC TLS anomaly detection",
    "model_selection_metric": "Validation PR-AUC",
    "test_threshold": 0.5,
    "feature_sets": ["A", "B", "C"],
    "models": list(models.keys()),
    "validation_comparisons": validation_results,
    "selected_model_test_results": test_results,
    "warning": (
        "A and B contain anomaly-associated missingness. "
        "Their results are exploratory and may be affected "
        "by missingness leakage. C is the primary "
        "conservative feature-set evaluation."
    )
}

with open(
    RESULTS / "experiment_summary.json",
    "w"
) as file:
    json.dump(summary, file, indent=4)

print("\n" + "=" * 60)
print("PHASE 11 EXPERIMENT COMPLETED")
print("=" * 60)

print("\nValidation comparison:")
print(validation_df.to_string(index=False))

print("\nSelected-model test results:")
print(test_df.to_string(index=False))

print("\nResults saved in:", RESULTS)
print("Models saved in:", MODELS_DIR)

