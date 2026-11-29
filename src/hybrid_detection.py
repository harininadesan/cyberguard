from pathlib import Path
import pandas as pd
import numpy as np
import joblib

from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score
)

project_path = Path(__file__).resolve().parents[1]

data_path = (
    project_path / "data" / "processed" / "multi_attack"
    / "training_data_cleaned.csv"
)

isolation_path = (
    project_path / "reports" / "isolation_forest_model.pkl"
)

output_path = (
    project_path / "reports" / "hybrid_detection_results.csv"
)

print("Loading dataset...")

df = pd.read_csv(data_path)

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

y_train = training_df["Label"]
y_validation = validation_df["Label"]

X_train = X_train.replace([np.inf, -np.inf], np.nan)
X_validation = X_validation.replace([np.inf, -np.inf], np.nan)

print("\nLoading Isolation Forest model...")

isolation_data = joblib.load(isolation_path)

isolation_model = isolation_data["model"]
isolation_imputer = isolation_data["imputer"]

isolation_features = isolation_data["features"]

X_validation_isolation = X_validation[isolation_features]

X_validation_isolation = isolation_imputer.transform(
    X_validation_isolation
)

print("\nCalculating Isolation Forest anomaly scores...")

anomaly_scores = isolation_model.decision_function(
    X_validation_isolation
)

print("\nBuilding Random Forest model...")

random_forest = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("classifier", RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    ))
])

print("\nTraining Random Forest on the same training captures...")

random_forest.fit(X_train, y_train)

print("\nCalculating Random Forest attack probabilities...")

attack_index = list(
    random_forest.classes_
).index("ATTACK")

attack_probabilities = random_forest.predict_proba(
    X_validation
)[:, attack_index]

rf_threshold = 0.20
if_threshold = 0.10

rf_predictions = attack_probabilities >= rf_threshold

if_predictions = anomaly_scores < if_threshold

strategies = {
    "Random Forest Only": rf_predictions,
    "Isolation Forest Only": if_predictions,
    "Hybrid OR": rf_predictions | if_predictions,
    "Hybrid AND": rf_predictions & if_predictions
}

print("\nHYBRID DETECTION COMPARISON")

results = []

for strategy, predictions in strategies.items():

    predicted_labels = [
        "ATTACK" if prediction else "BENIGN"
        for prediction in predictions
    ]

    tn, fp, fn, tp = confusion_matrix(
        y_validation,
        predicted_labels,
        labels=["BENIGN", "ATTACK"]
    ).ravel()

    precision = precision_score(
        y_validation,
        predicted_labels,
        pos_label="ATTACK",
        zero_division=0
    )

    recall = recall_score(
        y_validation,
        predicted_labels,
        pos_label="ATTACK",
        zero_division=0
    )

    f1 = f1_score(
        y_validation,
        predicted_labels,
        pos_label="ATTACK",
        zero_division=0
    )

    fpr = fp / (fp + tn) if (fp + tn) else 0

    results.append({
        "Strategy": strategy,
        "True Positives": tp,
        "False Positives": fp,
        "False Negatives": fn,
        "True Negatives": tn,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1,
        "False Positive Rate": fpr
    })

    print("\nStrategy:", strategy)
    print("Detected attacks:", tp)
    print("Missed attacks:", fn)
    print("False positives:", fp)
    print("Precision:", round(precision, 4))
    print("Recall:", round(recall, 4))
    print("F1-score:", round(f1, 4))
    print("False Positive Rate:", round(fpr, 6))

    print("\nCAPTURE-WISE HYBRID COMPARISON")

capture_values = validation_df["Capture"].to_numpy()
actual_values = y_validation.to_numpy()

for capture in validation_df["Capture"].unique():

    mask = capture_values == capture

    actual = actual_values[mask]

    print("\nCapture:", capture)

    for strategy, predictions in strategies.items():

        predicted_labels = [
            "ATTACK" if prediction else "BENIGN"
            for prediction in predictions[mask]
        ]

        tn, fp, fn, tp = confusion_matrix(
            actual,
            predicted_labels,
            labels=["BENIGN", "ATTACK"]
        ).ravel()

        precision = precision_score(
            actual,
            predicted_labels,
            pos_label="ATTACK",
            zero_division=0
        )

        recall = recall_score(
            actual,
            predicted_labels,
            pos_label="ATTACK",
            zero_division=0
        )

        f1 = f1_score(
            actual,
            predicted_labels,
            pos_label="ATTACK",
            zero_division=0
        )

        print("\nStrategy:", strategy)
        print("Detected:", tp)
        print("Missed:", fn)
        print("False positives:", fp)
        print("Precision:", round(precision, 4))
        print("Recall:", round(recall, 4))
        print("F1-score:", round(f1, 4))

results_df = pd.DataFrame(results)

results_df.to_csv(output_path, index=False)

print("\nComparison saved at:", output_path)

print("\nHYBRID DETECTION EXPERIMENT COMPLETED!")
