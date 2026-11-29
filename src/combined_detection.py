from pathlib import Path
import pandas as pd
import numpy as np
import joblib

project_path = Path(__file__).resolve().parents[1]

model_path = (
    project_path
    / "reports"
    / "multi_attack_random_forest_model.pkl"
)

data_path = (
    project_path
    / "data"
    / "processed"
    / "multi_attack"
    / "testing_data_cleaned.csv"
)

output_path = (
    project_path
    / "reports"
    / "combined_detection_results.csv"
)

print("Loading model and network traffic...")

model = joblib.load(model_path)
df = pd.read_csv(data_path)

features = list(model.feature_names_in_)

X = df[features].replace([np.inf, -np.inf], np.nan)

print("Generating Random Forest predictions...")

predictions = model.predict(X)
probabilities = model.predict_proba(X)

attack_index = list(model.classes_).index("ATTACK")

df["RF_Prediction"] = predictions

df["RF_Attack_Probability"] = (
    probabilities[:, attack_index]
)

print("Applying investigation rule...")

rule_condition = (
    (df["Destination Port"] == 80)
    & (df["Packet Length Mean"] == 0)
)

df["Rule_Match"] = rule_condition.fillna(False)

df["Alert_Category"] = "NO_ALERT"

both = (
    (df["RF_Prediction"] == "ATTACK")
    & df["Rule_Match"]
)

ml_only = (
    (df["RF_Prediction"] == "ATTACK")
    & (~df["Rule_Match"])
)

rule_only = (
    (df["RF_Prediction"] == "BENIGN")
    & df["Rule_Match"]
)

df.loc[both, "Alert_Category"] = "MULTIPLE_EVIDENCE"

df.loc[ml_only, "Alert_Category"] = "ML_DETECTION"

df.loc[rule_only, "Alert_Category"] = "RULE_REVIEW"

df["Detection_Evidence"] = ""

df.loc[both, "Detection_Evidence"] = (
    "Random Forest prediction and web investigation rule matched"
)

df.loc[ml_only, "Detection_Evidence"] = (
    "Random Forest predicted potential attack"
)

df.loc[rule_only, "Detection_Evidence"] = (
    "Web investigation rule matched; ML predicted benign"
)

print("\nCOMBINED DETECTION RESULTS")

print("Total records:", len(df))

print("\nAlert category counts:")

print(df["Alert_Category"].value_counts())

print("\nResults by capture:")

for capture in df["Capture"].unique():

    capture_df = df[df["Capture"] == capture]

    print("\nCapture:", capture)

    print(
        capture_df["Alert_Category"].value_counts()
    )

df.to_csv(output_path, index=False)

print("\nResults saved to:", output_path)

print("\nCOMBINED DETECTION COMPLETED!")