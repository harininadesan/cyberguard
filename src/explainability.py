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
    / "explainability_results.csv"
)

print("Loading Random Forest model...")

model = joblib.load(model_path)

print("Loading network traffic data...")

df = pd.read_csv(data_path)

features = list(model.feature_names_in_)

X = df[features].replace([np.inf, -np.inf], np.nan)

print("\nCalculating feature importance...")

classifier = model.named_steps["classifier"]

importance = pd.DataFrame({
    "Feature": features,
    "Importance": classifier.feature_importances_
})

importance = importance.sort_values(
    by="Importance",
    ascending=False
)

print("\nTOP 15 IMPORTANT FEATURES")

print(importance.head(15).to_string(index=False))

print("\nGenerating individual prediction evidence...")

predictions = model.predict(X)

probabilities = model.predict_proba(X)

attack_index = list(model.classes_).index("ATTACK")

df["RF_Prediction"] = predictions

df["RF_Attack_Probability"] = probabilities[:, attack_index]

df["Actual_Status"] = np.where(
    df["Label"] == "BENIGN",
    "BENIGN",
    "ATTACK"
)

df["Prediction_Correct"] = (
    df["RF_Prediction"] == df["Actual_Status"]
)

selected_features = importance.head(10)["Feature"].tolist()

for feature in selected_features:
    df[f"Evidence_{feature}"] = df[feature]

result_columns = [
    "Label",
    "Capture",
    "RF_Prediction",
    "RF_Attack_Probability",
    "Prediction_Correct"
]

result_columns += [
    f"Evidence_{feature}"
    for feature in selected_features
]

results = df[result_columns].copy()

results.to_csv(output_path, index=False)

importance.to_csv(
    project_path / "reports" / "feature_importance_details.csv",
    index=False
)

print("\nExplainability results saved:")
print(output_path)

print("\nFeature importance saved:")
print(project_path / "reports" / "feature_importance_details.csv")

print("\nEXPLAINABILITY MODULE COMPLETED!")