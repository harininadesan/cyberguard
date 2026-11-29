from pathlib import Path
import pandas as pd

from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

import joblib

project_path = Path(__file__).resolve().parents[1]

train_path = project_path / "data" / "processed" / "splits" / "train_data.csv"

test_path = project_path / "data" / "processed" / "splits" / "test_data.csv"

model_path = project_path / "reports" / "random_forest_model.pkl"

print("Loading training and testing datasets...")

train_df = pd.read_csv(train_path)
test_df = pd.read_csv(test_path)

X_train = train_df.drop(columns=["Label"])
y_train = train_df["Label"]

X_test = test_df.drop(columns=["Label"])
y_test = test_df["Label"]

print("\nBuilding Random Forest pipeline...")

model = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("classifier", RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    ))
])

print("\nTraining Random Forest model...")

model.fit(X_train, y_train)

print("\nMaking predictions...")

y_pred = model.predict(X_test)

print("\nMODEL EVALUATION")

print("\nAccuracy:", accuracy_score(y_test, y_pred))

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

print("\nSaving trained model...")

joblib.dump(model, model_path)

print("\nRandom Forest training completed!")
print("Model saved at:", model_path)