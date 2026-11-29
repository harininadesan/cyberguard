from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

input_path = (
    project_path
    / "data"
    / "raw"
    / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
)

print("Loading dataset...")

df = pd.read_csv(input_path, encoding="latin1")

df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()

df = df.replace([np.inf, -np.inf], np.nan)

actual_attack = df["Label"] != "BENIGN"

rules = {
    "Rule A - Port 80 and long duration": (
        (df["Destination Port"] == 80)
        & (df["Flow Duration"] > 1000000)
    ),

    "Rule B - Port 80 and zero active time": (
        (df["Destination Port"] == 80)
        & (df["Active Mean"] == 0)
    ),

    "Rule C - Port 80 and zero idle time": (
        (df["Destination Port"] == 80)
        & (df["Idle Mean"] == 0)
    ),

    "Rule D - Port 80 and zero packet length mean": (
        (df["Destination Port"] == 80)
        & (df["Packet Length Mean"] == 0)
    )
}

print("\nCANDIDATE RULE EVALUATION")

for name, condition in rules.items():

    condition = condition.fillna(False)

    tp = (condition & actual_attack).sum()
    fp = (condition & ~actual_attack).sum()
    fn = (~condition & actual_attack).sum()

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    print("\n", name)
    print("Detected attacks:", tp)
    print("False positives:", fp)
    print("Missed attacks:", fn)
    print("Precision:", round(precision, 4))
    print("Recall:", round(recall, 4))
    print("F1-score:", round(f1, 4))

combined = pd.Series(False, index=df.index)

for condition in rules.values():
    combined |= condition.fillna(False)

tp = (combined & actual_attack).sum()
fp = (combined & ~actual_attack).sum()
fn = (~combined & actual_attack).sum()

precision = tp / (tp + fp) if tp + fp else 0
recall = tp / (tp + fn) if tp + fn else 0

f1 = (
    2 * precision * recall / (precision + recall)
    if precision + recall else 0
)

print("\nCOMBINED RULES")
print("Detected attacks:", tp)
print("False positives:", fp)
print("Missed attacks:", fn)
print("Precision:", round(precision, 4))
print("Recall:", round(recall, 4))
print("F1-score:", round(f1, 4))

print("\nCANDIDATE RULE TESTING COMPLETED!")