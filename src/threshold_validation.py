from pathlib import Path
import pandas as pd
import joblib

from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline

from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

project_path = Path(__file__).resolve().parents[1]

data_path = project_path / "data" / "processed" / "multi_attack" / "training_data_cleaned.csv"

original_model_path = project_path / "reports" / "random_forest_model.pkl"

output_path = project_path / "reports" / "validation_threshold_comparison.csv"

print("Loading training dataset...")

df = pd.read_csv(data_path)

original_model = joblib.load(original_model_path)

feature_names = list(original_model.feature_names_in_)

validation_captures = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv"
]

validation_df = df[df["Capture"].isin(validation_captures)].copy()

training_df = df[~df["Capture"].isin(validation_captures)].copy()

X_train = training_df[feature_names]
y_train = training_df["Label"]

X_val = validation_df[feature_names]
y_val = validation_df["Label"]

print("\nTraining records:", len(X_train))
print("Validation records:", len(X_val))

print("\nValidation class distribution:")
print(y_val.value_counts())

print("\nBuilding validation model...")

model = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("classifier", RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    ))
])
print("\nTRAINING ATTACK CATEGORY DISTRIBUTION")

training_attack_rows = training_df[
    training_df["Label"] != "BENIGN"
]

print(training_attack_rows["Capture"].value_counts())

print("\nVALIDATION ATTACK CATEGORY DISTRIBUTION")

validation_attack_rows = validation_df[
    validation_df["Label"] != "BENIGN"
]

print(validation_attack_rows["Capture"].value_counts())
print("\nTraining model on training captures...")

model.fit(X_train, y_train)

print("\nCalculating validation probabilities...")

probabilities = model.predict_proba(X_val)

attack_index = list(model.classes_).index("ATTACK")

attack_probabilities = probabilities[:, attack_index]

thresholds = [0.50, 0.40, 0.35, 0.30, 0.25, 0.20, 0.10]

results = []

print("\nVALIDATION THRESHOLD COMPARISON")

for threshold in thresholds:

    predictions = [
        "ATTACK" if probability >= threshold else "BENIGN"
        for probability in attack_probabilities
    ]

    tn, fp, fn, tp = confusion_matrix(
        y_val,
        predictions,
        labels=["BENIGN", "ATTACK"]
    ).ravel()

    precision = precision_score(
        y_val,
        predictions,
        pos_label="ATTACK",
        zero_division=0
    )

    recall = recall_score(
        y_val,
        predictions,
        pos_label="ATTACK",
        zero_division=0
    )

    f1 = f1_score(
        y_val,
        predictions,
        pos_label="ATTACK",
        zero_division=0
    )

    fpr = fp / (fp + tn) if (fp + tn) else 0

    results.append({
        "Threshold": threshold,
        "Detected Attacks": tp,
        "Missed Attacks": fn,
        "False Positives": fp,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1,
        "False Positive Rate": fpr
    })

    print("\nThreshold:", threshold)
    print("Detected attacks:", tp)
    print("Missed attacks:", fn)
    print("False positives:", fp)
    print("Precision:", round(precision, 4))
    print("Recall:", round(recall, 4))
    print("F1 Score:", round(f1, 4))
    print("False Positive Rate:", round(fpr, 6))
    print("\nCAPTURE-WISE VALIDATION AT THRESHOLD 0.20")

validation_df = validation_df.copy()

validation_df["Attack_Probability"] = attack_probabilities

validation_df["Prediction"] = [
    "ATTACK" if p >= 0.20 else "BENIGN"
    for p in attack_probabilities
]

for capture, group in validation_df.groupby("Capture"):

    actual = group["Label"]
    predicted = group["Prediction"]

    tn, fp, fn, tp = confusion_matrix(
        actual,
        predicted,
        labels=["BENIGN", "ATTACK"]
    ).ravel()

    precision = precision_score(
        actual,
        predicted,
        pos_label="ATTACK",
        zero_division=0
    )

    recall = recall_score(
        actual,
        predicted,
        pos_label="ATTACK",
        zero_division=0
    )

    f1 = f1_score(
        actual,
        predicted,
        pos_label="ATTACK",
        zero_division=0
    )

    print("\nCapture:", capture)
    print("Actual attacks:", tp + fn)
    print("Detected attacks:", tp)
    print("Missed attacks:", fn)
    print("False positives:", fp)
    print("Precision:", round(precision, 4))
    print("Recall:", round(recall, 4))
    print("F1-score:", round(f1, 4))

results_df = pd.DataFrame(results)

results_df.to_csv(output_path, index=False)

print("\nValidation results saved at:")
print(output_path)

print("\nTHRESHOLD VALIDATION COMPLETED!")