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

condition = (
    (df["Destination Port"] == 80)
    & (df["Packet Length Mean"] == 0)
)

condition = condition.fillna(False)

df["Rule_D_Detected"] = condition

print("\nRULE D - ATTACK CATEGORY ANALYSIS")

for label in df["Label"].unique():

    category = df[df["Label"] == label]

    total = len(category)

    detected = category["Rule_D_Detected"].sum()

    missed = total - detected

    detection_rate = (
        detected / total * 100
        if total > 0 else 0
    )

    print("\nCategory:", label)
    print("Total records:", total)
    print("Detected:", detected)
    print("Missed:", missed)
    print("Detection rate:", round(detection_rate, 2), "%")

print("\nRULE D ANALYSIS COMPLETED!")