from pathlib import Path
import pandas as pd
import numpy as np
import joblib

from sklearn.impute import SimpleImputer
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score
)

project_path = Path(__file__).resolve().parents[1]

training_path = (
    project_path / "data" / "processed" / "multi_attack"
    / "training_data_cleaned.csv"
)

validation_path = (
    project_path / "data" / "processed" / "multi_attack"
    / "training_data_cleaned.csv"
)

model_path = project_path / "reports" / "isolation_forest_model.pkl"

print("Loading training and validation datasets...")

df = pd.read_csv(training_path)

training_captures = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
]

validation_captures = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv"
]

training_df = df[df["Capture"].isin(training_captures)].copy()

validation_df = df[df["Capture"].isin(validation_captures)].copy()

print("\nTraining records:", len(training_df))
print("Validation records:", len(validation_df))

feature_columns = [
    column for column in training_df.columns
    if column not in ["Label", "Capture"]
]

X_train = training_df[feature_columns]
X_validation = validation_df[feature_columns]

y_validation = validation_df["Label"]

print("\nPreparing missing and infinite values...")

X_train = X_train.replace([np.inf, -np.inf], np.nan)
X_validation = X_validation.replace([np.inf, -np.inf], np.nan)

imputer = SimpleImputer(strategy="median")

X_train = imputer.fit_transform(X_train)
X_validation = imputer.transform(X_validation)

print("\nBuilding Isolation Forest model...")

model = IsolationForest(
    n_estimators=100,
    contamination="auto",
    random_state=42,
    n_jobs=-1
)

print("\nTraining Isolation Forest...")

model.fit(X_train)

print("\nDetecting anomalies...")
anomaly_scores = model.decision_function(X_validation)

print("\nANOMALY THRESHOLD EXPERIMENT")

from sklearn.metrics import confusion_matrix

thresholds = [
    0.12,
    0.10,
    0.08,
    0.06,
    0.04,
    0.02,
    0.00,
    -0.02
]

for threshold in thresholds:

    predicted_labels = [
        "ATTACK" if score < threshold else "BENIGN"
        for score in anomaly_scores
    ]

    tn, fp, fn, tp = confusion_matrix(
        y_validation,
        predicted_labels,
        labels=["BENIGN", "ATTACK"]
    ).ravel()

    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0
    )

    fpr = fp / (fp + tn) if (fp + tn) else 0

    print("\nThreshold:", threshold)
    print("Detected attacks:", tp)
    print("Missed attacks:", fn)
    print("False positives:", fp)
    print("Precision:", round(precision, 4))
    print("Recall:", round(recall, 4))
    print("F1-score:", round(f1, 4))
    print("False Positive Rate:", round(fpr, 6))


print("\nANOMALY SCORE ANALYSIS")

anomaly_scores = model.decision_function(X_validation)

score_df = pd.DataFrame({
    "Label": y_validation.values,
    "Anomaly_Score": anomaly_scores
})

print("\nBENIGN Score Statistics:")
print(
    score_df[score_df["Label"] == "BENIGN"]
    ["Anomaly_Score"].describe()
)

print("\nATTACK Score Statistics:")
print(
    score_df[score_df["Label"] == "ATTACK"]
    ["Anomaly_Score"].describe()
)
predictions = model.predict(X_validation)

predicted_labels = [
    "ATTACK" if prediction == -1 else "BENIGN"
    for prediction in predictions
]

print("\nCAPTURE-WISE ISOLATION FOREST RESULTS")

validation_results = validation_df.copy()

validation_results["Anomaly_Score"] = anomaly_scores

validation_results["Prediction"] = [
    "ATTACK" if score < 0.10 else "BENIGN"
    for score in anomaly_scores
]

for capture, group in validation_results.groupby("Capture"):

    actual = group["Label"]
    predicted = group["Prediction"]

    tn, fp, fn, tp = confusion_matrix(
        actual,
        predicted,
        labels=["BENIGN", "ATTACK"]
    ).ravel()

    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    print("\nCapture:", capture)
    print("Actual attacks:", tp + fn)
    print("Detected attacks:", tp)
    print("Missed attacks:", fn)
    print("False positives:", fp)
    print("Precision:", round(precision, 4))
    print("Recall:", round(recall, 4))
    print("F1-score:", round(f1, 4))

print("\nISOLATION FOREST RESULTS")

print("\nConfusion Matrix:")

print(
    confusion_matrix(
        y_validation,
        predicted_labels,
        labels=["BENIGN", "ATTACK"]
    )
)

print("\nClassification Report:")

print(
    classification_report(
        y_validation,
        predicted_labels,
        labels=["BENIGN", "ATTACK"],
        zero_division=0
    )
)

print("\nAttack Detection Metrics:")

print(
    "Precision:",
    round(
        precision_score(
            y_validation,
            predicted_labels,
            pos_label="ATTACK",
            zero_division=0
        ),
        4
    )
)

print(
    "Recall:",
    round(
        recall_score(
            y_validation,
            predicted_labels,
            pos_label="ATTACK",
            zero_division=0
        ),
        4
    )
)

print(
    "F1-score:",
    round(
        f1_score(
            y_validation,
            predicted_labels,
            pos_label="ATTACK",
            zero_division=0
        ),
        4
    )
)

print("\nSaving Isolation Forest model...")

joblib.dump(
    {
        "model": model,
        "imputer": imputer,
        "features": feature_columns
    },
    model_path
)

print("\nModel saved at:", model_path)

print("\nISOLATION FOREST COMPLETED!")