from pathlib import Path
import pandas as pd
import numpy as np
import joblib

from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score
)

project_path = Path(__file__).resolve().parents[1]

raw_path = project_path / "data" / "raw" / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"

original_model_path = project_path / "reports" / "random_forest_model.pkl"

new_model_path = project_path / "reports" / "multi_attack_random_forest_model.pkl"

print("Loading original WebAttacks dataset...")

df = pd.read_csv(raw_path)

df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()

print("Original records:", len(df))

original_model = joblib.load(original_model_path)

feature_names = list(original_model.feature_names_in_)

X = df[feature_names].copy()

numeric_columns = X.select_dtypes(include=np.number).columns

X[numeric_columns] = X[numeric_columns].replace(
    [np.inf, -np.inf],
    np.nan
)

for column in [
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward"
]:
    X.loc[X[column] == -1, column] = np.nan

y_actual = df["Label"]

model = joblib.load(new_model_path)

print("\nGenerating predictions...")

predictions = model.predict(X)

df["Prediction"] = predictions

print("\nINDIVIDUAL ATTACK TYPE EVALUATION")

for attack_type, group in df.groupby("Label"):

    if attack_type == "BENIGN":
        continue

    actual = ["ATTACK"] * len(group)
    predicted = group["Prediction"].tolist()

    detected = (group["Prediction"] == "ATTACK").sum()
    missed = len(group) - detected

    precision = precision_score(
        actual,
        predicted,
        pos_label="ATTACK",
        zero_division=0
    )

    recall = recall_score(
        actual,
        predicted,
        pos_label="ATTACK",
        zero_division=0
    )

    f1 = f1_score(
        actual,
        predicted,
        pos_label="ATTACK",
        zero_division=0
    )

    print("\nAttack type:", attack_type)
    print("Actual records:", len(group))
    print("Detected:", detected)
    print("Missed:", missed)
    print("Detection rate:", round(recall * 100, 2), "%")
    print("Precision:", round(precision, 4))
    print("F1-score:", round(f1, 4))

print("\nOriginal attack distribution:")
print(df["Label"].value_counts())

print("\nCORRECTED ATTACK TYPE EVALUATION COMPLETED!")