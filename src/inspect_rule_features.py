from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

input_path = (
    project_path
    / "data"
    / "processed"
    / "multi_attack"
    / "testing_data_cleaned.csv"
)

print("Loading dataset...")

df = pd.read_csv(input_path)

features = [
    "Flow Packets/s",
    "Flow Bytes/s",
    "Total Fwd Packets",
    "Total Backward Packets"
]

df[features] = df[features].replace(
    [np.inf, -np.inf],
    np.nan
)

print("\nFEATURE DISTRIBUTION ANALYSIS")

for feature in features:

    print("\nFeature:", feature)

    for label in ["BENIGN", "ATTACK"]:

        values = df.loc[df["Label"] == label, feature].dropna()

        print("\nClass:", label)
        print("Count:", len(values))
        print("Minimum:", values.min())
        print("Median:", values.median())
        print("75th percentile:", values.quantile(0.75))
        print("90th percentile:", values.quantile(0.90))
        print("95th percentile:", values.quantile(0.95))
        print("99th percentile:", values.quantile(0.99))
        print("Maximum:", values.max())

print("\nFEATURE ANALYSIS COMPLETED!")