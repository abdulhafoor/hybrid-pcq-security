import pandas as pd
import joblib

from pathlib import Path
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    precision_score, recall_score, f1_score,
    average_precision_score, roc_auc_score,
    confusion_matrix
)
from sklearn.pipeline import Pipeline

root = Path(".")
data_path = root / "Dataset/Scenario_Split/HybridPQC_C_conservative_behaviour_SCENARIO_SPLIT.csv"

df = pd.read_csv(data_path)

metadata = [
    "ID", "label", "split",
    "taxonomy", "scenario_group", "scenario_id"
]

removed = [
    "e1_alg_suite_Unknown(0x11eb)",
    "e1_alg_suite_Unknown(0x11ec)",
    "e1_alg_suite_mlkem1024",
    "e1_alg_suite_mlkem768",
    "e1_alg_suite_x25519",
    "e1_alg_suite_nan"
]

features = [
    c for c in df.columns
    if c not in metadata + removed
]

train = df[df["split"] == "train"]
val = df[df["split"] == "val"]

X_train = train[features]
y_train = train["label"]

X_val = val[features]
y_val = val["label"]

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

print("\nVALIDATION RESULTS — WITHOUT ALGORITHM IDENTITY")
print("=" * 55)
print(f"Features used: {len(features)}")
print(f"Precision: {precision_score(y_val, pred, zero_division=0):.4f}")
print(f"Recall:    {recall_score(y_val, pred, zero_division=0):.4f}")
print(f"F1:        {f1_score(y_val, pred, zero_division=0):.4f}")
print(f"PR-AUC:    {average_precision_score(y_val, prob):.4f}")
print(f"ROC-AUC:   {roc_auc_score(y_val, prob):.4f}")
print(f"TN={tn}, FP={fp}, FN={fn}, TP={tp}")

print("\nPER-SCENARIO RESULTS")
val_result = val[["scenario_id", "label"]].copy()
val_result["prediction"] = pred

for scenario, group in val_result.groupby("scenario_id"):
    print(
        scenario,
        "actual=", group["label"].iloc[0],
        "predicted anomalies=", int(group["prediction"].sum()),
        "records=", len(group)
    )

output = root / "Phase11_ML/models/experiment_without_algorithm_identity.joblib"
joblib.dump(model, output)

print(f"\nExperimental model saved: {output}")
