from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

input_path = (
    project_path
    / "data"
    / "raw"
    / "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv"
)

print("Loading independent dataset...")

df = pd.read_csv(input_path)

df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()

df = df.replace([np.inf, -np.inf], np.nan)

actual_attack = df["Label"] != "BENIGN"

predicted_attack = (
    (df["Destination Port"] == 80)
    & (df["Packet Length Mean"] == 0)
)

predicted_attack = predicted_attack.fillna(False)

tp = (actual_attack & predicted_attack).sum()
fp = (~actual_attack & predicted_attack).sum()
fn = (actual_attack & ~predicted_attack).sum()
tn = (~actual_attack & ~predicted_attack).sum()

precision = tp / (tp + fp) if tp + fp else 0
recall = tp / (tp + fn) if tp + fn else 0

f1 = (
    2 * precision * recall / (precision + recall)
    if precision + recall else 0
)

print("\nRULE D - INDEPENDENT CAPTURE VALIDATION")

print("Total records:", len(df))
print("Actual attacks:", actual_attack.sum())
print("Detected attacks:", tp)
print("Missed attacks:", fn)
print("False positives:", fp)
print("True negatives:", tn)

print("\nPrecision:", round(precision, 4))
print("Recall:", round(recall, 4))
print("F1-score:", round(f1, 4))

print("\nRULE D VALIDATION COMPLETED!")