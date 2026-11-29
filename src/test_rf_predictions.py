from pathlib import Path
import joblib
import pandas as pd
import numpy as np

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

print("Loading model and dataset...")

model = joblib.load(model_path)
df = pd.read_csv(data_path)

features = list(model.feature_names_in_)

X = df[features].replace([np.inf, -np.inf], np.nan)

print("\nGenerating predictions...")

predictions = model.predict(X)

probabilities = model.predict_proba(X)

attack_index = list(model.classes_).index("ATTACK")

df["RF_Prediction"] = predictions
df["RF_Attack_Probability"] = probabilities[:, attack_index]

print("\nPREDICTION RESULTS")

print("Total records:", len(df))

print(
    "Predicted attacks:",
    (df["RF_Prediction"] == "ATTACK").sum()
)

print(
    "Predicted benign:",
    (df["RF_Prediction"] == "BENIGN").sum()
)

print("\nSample predictions:")

print(
    df[
        ["Label", "RF_Prediction", "RF_Attack_Probability"]
    ].head(10)
)

print("\nRANDOM FOREST PREDICTION TEST COMPLETED!")