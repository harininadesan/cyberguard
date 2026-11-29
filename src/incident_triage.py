from pathlib import Path
import pandas as pd

project_path = Path(__file__).resolve().parents[1]

input_path = (
    project_path
    / "reports"
    / "combined_detection_results.csv"
)

output_path = (
    project_path
    / "reports"
    / "incident_triage_results.csv"
)

print("Loading combined detection results...")

df = pd.read_csv(input_path)

print("Total records:", len(df))

print("\nAssigning incident severity...")

df["Severity"] = "NONE"
df["Priority_Score"] = 0
df["Triage_Reason"] = ""
df["Recommended_Action"] = ""

multiple = df["Alert_Category"] == "MULTIPLE_EVIDENCE"

rule_only = df["Alert_Category"] == "RULE_REVIEW"

ml_only = df["Alert_Category"] == "ML_DETECTION"

df.loc[multiple, "Severity"] = "HIGH"
df.loc[multiple, "Priority_Score"] = 75

df.loc[multiple, "Triage_Reason"] = (
    "Both detection methods identified suspicious activity"
)

df.loc[multiple, "Recommended_Action"] = (
    "Prioritise investigation and examine network evidence"
)

df.loc[rule_only, "Severity"] = "MEDIUM"
df.loc[rule_only, "Priority_Score"] = 50

df.loc[rule_only, "Triage_Reason"] = (
    "Web traffic investigation rule matched"
)

df.loc[rule_only, "Recommended_Action"] = (
    "Review network traffic and verify suspicious behaviour"
)

df.loc[ml_only, "Severity"] = "LOW"
df.loc[ml_only, "Priority_Score"] = 30

df.loc[ml_only, "Triage_Reason"] = (
    "Random Forest identified a potential attack"
)

df.loc[ml_only, "Recommended_Action"] = (
    "Review model prediction and supporting network features"
)

print("\nTRIAGE RESULTS")

print("\nSeverity distribution:")

print(df["Severity"].value_counts())

print("\nPriority score distribution:")

print(df["Priority_Score"].value_counts().sort_index(ascending=False))

df.to_csv(output_path, index=False)

print("\nResults saved to:", output_path)

print("\nINCIDENT TRIAGE COMPLETED!")