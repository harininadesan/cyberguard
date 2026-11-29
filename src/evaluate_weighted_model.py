from pathlib import Path
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

project_path = Path(__file__).resolve().parents[1]

test_path = project_path / "data" / "processed" / "multi_attack" / "testing_data_cleaned.csv"

model_path = project_path / "reports" / "weighted_random_forest_model.pkl"

print("Loading independent testing dataset...")

df = pd.read_csv(test_path)

original_model = joblib.load(
    project_path / "reports" / "random_forest_model.pkl"
)

feature_names = list(original_model.feature_names_in_)

X_test = df[feature_names]
y_test = df["Label"]

model = joblib.load(model_path)

print("\nMaking predictions...")

y_pred = model.predict(X_test)

print("\nWEIGHTED MODEL EVALUATION")

print("\nAccuracy:", accuracy_score(y_test, y_pred))

print("\nClassification Report:")

print(classification_report(
    y_test,
    y_pred,
    labels=["BENIGN", "ATTACK"],
    zero_division=0
))

print("\nConfusion Matrix:")

print(confusion_matrix(
    y_test,
    y_pred,
    labels=["BENIGN", "ATTACK"]
))

print("\nPredicted Class Distribution:")
print(pd.Series(y_pred).value_counts())

print("\nWEIGHTED MODEL EVALUATION COMPLETED!")