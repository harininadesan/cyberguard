from pathlib import Path
import pandas as pd
import joblib

project_path = Path(__file__).resolve().parents[1]

data_path = project_path / "data" / "raw" / "Monday-WorkingHours.pcap_ISCX.csv"
model_path = project_path / "reports" / "random_forest_model.pkl"

print("Loading Monday dataset...")

df = pd.read_csv(data_path)
df.columns = df.columns.str.strip()

print("\nDataset Shape:")
print("Rows:", df.shape[0])
print("Columns:", df.shape[1])

print("\nAttack Distribution:")
print(df["Label"].astype(str).str.strip().value_counts())

print("\nLoading trained model...")

model = joblib.load(model_path)

expected_features = list(model.feature_names_in_)
actual_features = list(df.drop(columns=["Label"]).columns)

missing_features = [
    feature for feature in expected_features
    if feature not in actual_features
]

extra_features = [
    feature for feature in actual_features
    if feature not in expected_features
]

print("\nFEATURE COMPATIBILITY CHECK")
print("Expected model features:", len(expected_features))
print("Available dataset features:", len(actual_features))
print("Missing features:", missing_features)
print("Extra features:", extra_features)

print("\nExternal dataset inspection completed!")