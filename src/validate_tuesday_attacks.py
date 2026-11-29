from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import (
    confusion_matrix,
    classification_report,
    precision_score,
    recall_score,
    f1_score
)

project_path = Path(__file__).resolve().parents[1]

data_path = project_path / "data" / "raw" / "Tuesday-WorkingHours.pcap_ISCX.csv"
model_path = project_path / "reports" / "random_forest_model.pkl"

print("Loading Tuesday dataset...")

df = pd.read_csv(data_path)

df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()

print("\nLoading trained Random Forest model...")

model = joblib.load(model_path)

feature_names = list(model.feature_names_in_)

X_external = df[feature_names].copy()

print("\nCleaning external features...")

numeric_columns = X_external.select_dtypes(include=np.number).columns

X_external[numeric_columns] = X_external[numeric_columns].replace(
    [np.inf, -np.inf],
    np.nan
)

print("Infinite values:", np.isinf(X_external[numeric_columns]).sum().sum())
print("Missing values:", X_external.isnull().sum().sum())

print("\nPreparing actual labels...")

y_true = df["Label"].apply(
    lambda label: "BENIGN" if label == "BENIGN" else "ATTACK"
)

print("\nMaking predictions...")

raw_predictions = model.predict(X_external)

y_pred = pd.Series(raw_predictions).apply(
    lambda label: "BENIGN" if label == "BENIGN" else "ATTACK"
)

print("\nTUESDAY EXTERNAL VALIDATION RESULTS")

print("\nActual Class Distribution:")
print(y_true.value_counts())

print("\nPredicted Class Distribution:")
print(y_pred.value_counts())

print("\nConfusion Matrix:")
print(confusion_matrix(
    y_true,
    y_pred,
    labels=["BENIGN", "ATTACK"]
))

print("\nClassification Report:")
print(classification_report(
    y_true,
    y_pred,
    labels=["BENIGN", "ATTACK"],
    zero_division=0
))

print("\nKEY EVALUATION METRICS")

print("Attack Precision:", round(
    precision_score(y_true, y_pred, pos_label="ATTACK"), 4
))

print("Attack Recall:", round(
    recall_score(y_true, y_pred, pos_label="ATTACK"), 4
))

print("Attack F1 Score:", round(
    f1_score(y_true, y_pred, pos_label="ATTACK"), 4
))

false_positives = ((y_true == "BENIGN") & (y_pred == "ATTACK")).sum()

false_positive_rate = false_positives / (y_true == "BENIGN").sum()

print("\nFALSE POSITIVE ANALYSIS")
print("False positives:", false_positives)
print("False positive rate:", round(false_positive_rate * 100, 4), "%")

print("\nTuesday external validation completed!")