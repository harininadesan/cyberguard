from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import confusion_matrix, classification_report

project_path = Path(__file__).resolve().parents[1]

data_path = project_path / "data" / "raw" / "Monday-WorkingHours.pcap_ISCX.csv"
model_path = project_path / "reports" / "random_forest_model.pkl"

print("Loading external Monday dataset...")

df = pd.read_csv(data_path)

df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()

print("\nLoading trained Random Forest model...")

model = joblib.load(model_path)

feature_names = list(model.feature_names_in_)

X_external = df[feature_names].copy()
y_true = df["Label"]

print("\nChecking external dataset quality...")

numeric_columns = X_external.select_dtypes(include=np.number).columns

X_external[numeric_columns] = X_external[numeric_columns].replace(
    [np.inf, -np.inf],
    np.nan
)

print("Infinite values after cleaning:",
      np.isinf(X_external[numeric_columns]).sum().sum())

print("Missing values:", X_external.isnull().sum().sum())

print("\nMaking external predictions...")

y_pred = model.predict(X_external)

print("\nEXTERNAL VALIDATION RESULTS")

print("\nActual Class Distribution:")
print(y_true.value_counts())

print("\nPredicted Class Distribution:")
print(pd.Series(y_pred).value_counts())

print("\nConfusion Matrix:")
print(confusion_matrix(y_true, y_pred, labels=["BENIGN", "DDoS"]))

print("\nClassification Report:")
print(classification_report(
    y_true,
    y_pred,
    labels=["BENIGN", "DDoS"],
    zero_division=0
))

false_positives = ((y_true == "BENIGN") & (y_pred == "DDoS")).sum()

false_positive_rate = false_positives / len(y_true)

print("\nFALSE POSITIVE ANALYSIS")
print("False positives:", false_positives)
print("False positive rate:", round(false_positive_rate * 100, 4), "%")

print("\nExternal validation completed!")