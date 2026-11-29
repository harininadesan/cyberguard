from pathlib import Path
import pandas as pd
import joblib

from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline

project_path = Path(__file__).resolve().parents[1]

data_path = project_path / "data" / "processed" / "multi_attack" / "training_data_cleaned.csv"

original_model_path = project_path / "reports" / "random_forest_model.pkl"

new_model_path = project_path / "reports" / "multi_attack_random_forest_model.pkl"

print("Loading training dataset...")

df = pd.read_csv(data_path)

print("Dataset shape:", df.shape)

print("\nLoading selected feature names...")

original_model = joblib.load(original_model_path)

feature_names = list(original_model.feature_names_in_)

X_train = df[feature_names]
y_train = df["Label"]

print("\nTraining records:", len(X_train))
print("Number of features:", len(feature_names))

print("\nClass distribution:")
print(y_train.value_counts())

print("\nBuilding Random Forest pipeline...")

model = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("classifier", RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    ))
])

print("\nTraining multi-attack Random Forest model...")

model.fit(X_train, y_train)

print("\nSaving trained model...")

joblib.dump(model, new_model_path)

print("\nMULTI-ATTACK MODEL TRAINING COMPLETED!")

print("Model saved at:", new_model_path)