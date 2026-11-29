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

features = [
    "Destination Port",
    "Flow Duration",
    "Packet Length Mean",
    "Packet Length Std",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "Active Mean",
    "Idle Mean"
]

df[features] = df[features].replace(
    [np.inf, -np.inf],
    np.nan
)

attack_labels = [
    label for label in df["Label"].unique()
    if label != "BENIGN"
]

print("\nWEB ATTACK FEATURE ANALYSIS")

for feature in features:

    print("\nFeature:", feature)

    for label in ["BENIGN"] + attack_labels:

        values = df.loc[df["Label"] == label, feature].dropna()

        if len(values) == 0:
            continue

        print("\nCategory:", label)
        print("Count:", len(values))
        print("Median:", round(values.median(), 4))
        print("90th percentile:", round(values.quantile(0.90), 4))
        print("Maximum:", round(values.max(), 4))

print("\nWEB FEATURE INSPECTION COMPLETED!")