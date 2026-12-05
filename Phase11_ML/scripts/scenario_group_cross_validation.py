import pandas as pd
import numpy as np

from pathlib import Path
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    precision_score, recall_score, f1_score,
    average_precision_score, roc_auc_score,
    confusion_matrix
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline

path = Path(
    "Dataset/Scenario_Split/"
    "HybridPQC_C_conservative_behaviour_SCENARIO_SPLIT.csv"
)

df = pd.read_csv(path)

metadata = [
    "ID", "label", "split",
    "taxonomy", "scenario_group", "scenario_id"
]

X = df.drop(columns=metadata)
y = df["label"]
groups = df["scenario_id"]

cv = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

results = []
all_predictions = []

print("5-FOLD SCENARIO-GROUP CROSS-VALIDATION")
print("=" * 65)

for fold, (train_idx, val_idx) in enumerate(
    cv.split(X, y, groups), start=1
):
    X_train, X_val = X.iloc[train_idx], X.iloc[val_idx]
    y_train, y_val = y.iloc[train_idx], y.iloc[val_idx]

    train_groups = set(groups.iloc[train_idx])
    val_groups = set(groups.iloc[val_idx])

    overlap = train_groups & val_groups

    if overlap:
        raise RuntimeError(f"Scenario leakage in fold {fold}: {overlap}")

    model = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("model", GradientBoostingClassifier(random_state=42))
    ])

    model.fit(X_train, y_train)

    pred = model.predict(X_val)
    prob = model.predict_proba(X_val)[:, 1]

    tn, fp, fn, tp = confusion_matrix(
        y_val, pred, labels=[0, 1]
    ).ravel()

    pr_auc = average_precision_score(y_val, prob)
    roc_auc = roc_auc_score(y_val, prob)

    results.append({
        "fold": fold,
        "scenarios": len(val_groups),
        "records": len(val_idx),
        "precision": precision_score(y_val, pred, zero_division=0),
        "recall": recall_score(y_val, pred, zero_division=0),
        "f1": f1_score(y_val, pred, zero_division=0),
        "pr_auc": pr_auc,
        "roc_auc": roc_auc,
        "TN": tn, "FP": fp, "FN": fn, "TP": tp
    })

    print(f"\nFOLD {fold}")
    print(f"Validation scenarios: {len(val_groups)}")
    print(f"Scenario overlap: {len(overlap)}")
    print(f"PR-AUC: {pr_auc:.4f}")
    print(f"ROC-AUC: {roc_auc:.4f}")
    print(f"Precision: {results[-1]['precision']:.4f}")
    print(f"Recall: {results[-1]['recall']:.4f}")
    print(f"F1: {results[-1]['f1']:.4f}")
    print(f"TN={tn}, FP={fp}, FN={fn}, TP={tp}")

    for idx, actual, prediction, probability in zip(
        val_idx, y_val, pred, prob
    ):
        all_predictions.append({
            "ID": df.iloc[idx]["ID"],
            "scenario_id": groups.iloc[idx],
            "actual": actual,
            "prediction": prediction,
            "anomaly_probability": probability,
            "fold": fold
        })

results_df = pd.DataFrame(results)
predictions_df = pd.DataFrame(all_predictions)

output_dir = Path("Phase11_ML/results")
output_dir.mkdir(parents=True, exist_ok=True)

results_df.to_csv(
    output_dir / "scenario_group_cv_metrics.csv",
    index=False
)

predictions_df.to_csv(
    output_dir / "scenario_group_cv_predictions.csv",
    index=False
)

print("\n" + "=" * 65)
print("CROSS-VALIDATION SUMMARY")
print("=" * 65)

for metric in ["precision", "recall", "f1", "pr_auc", "roc_auc"]:
    print(
        f"{metric}: "
        f"{results_df[metric].mean():.4f} "
        f"+/- {results_df[metric].std():.4f}"
    )

print("\nSaved:")
print("Phase11_ML/results/scenario_group_cv_metrics.csv")
print("Phase11_ML/results/scenario_group_cv_predictions.csv")
