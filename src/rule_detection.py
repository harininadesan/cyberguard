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

output_path = (
    project_path
    / "reports"
    / "rule_engine_results.csv"
)

print("Loading network traffic data...")

df = pd.read_csv(input_path)

print("Total records:", len(df))

df = df.replace([np.inf, -np.inf], np.nan)

required_columns = [
    "Destination Port",
    "Packet Length Mean",
    "Capture"
]

for column in required_columns:
    if column not in df.columns:
        raise ValueError(f"Missing required column: {column}")

print("\nApplying investigation rules...")

condition = (
    (df["Destination Port"] == 80)
    & (df["Packet Length Mean"] == 0)
)

condition = condition.fillna(False)

df["Rule_ID"] = ""
df["Rule_Name"] = ""
df["Detection_Reason"] = ""
df["Evidence"] = ""
df["Alert_Status"] = "NO_RULE_MATCH"

df.loc[condition, "Rule_ID"] = "WEB001"

df.loc[condition, "Rule_Name"] = (
    "Web Traffic Investigation Indicator"
)

df.loc[condition, "Detection_Reason"] = (
    "HTTP traffic with zero packet length mean"
)

df.loc[condition, "Evidence"] = (
    "Destination Port=80; Packet Length Mean=0"
)

df.loc[condition, "Alert_Status"] = "REVIEW_REQUIRED"

print("\nRULE ENGINE RESULTS")

print("Total records:", len(df))

print("Investigation indicators:", condition.sum())

print(
    "Records without rule matches:",
    (~condition).sum()
)

print("\nResults by capture:")

for capture in df["Capture"].unique():

    capture_df = df[df["Capture"] == capture]

    matched = (
        capture_df["Alert_Status"] == "REVIEW_REQUIRED"
    ).sum()

    print("\nCapture:", capture)
    print("Total records:", len(capture_df))
    print("Investigation indicators:", matched)

df.to_csv(output_path, index=False)

print("\nResults saved to:", output_path)

print("\nRULE ENGINE COMPLETED!")