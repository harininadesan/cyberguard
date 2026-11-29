from pathlib import Path
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

project_path = Path(__file__).resolve().parents[1]

test_path = project_path / "data" / "processed" / "multi_attack" / "testing_data_cleaned.csv"

model_path = project_path / "reports" / "multi_attack_random_forest_model.pkl"

output_path = project_path / "reports" / "capture_evaluation.csv"

print("Loading testing dataset...")

df = pd.read_csv(test_path)

original_model = joblib.load(
    project_path / "reports" / "random_forest_model.pkl"
)

feature_names = list(original_model.feature_names_in_)

X_test = df[feature_names]
y_test = df["Label"]

model = joblib.load(model_path)

print("\nGenerating predictions...")

df["Prediction"] = model.predict(X_test)

results = []

print("\nCAPTURE-WISE MODEL EVALUATION")

for capture, group in df.groupby("Capture"):

    actual = group["Label"]
    predicted = group["Prediction"]

    tn, fp, fn, tp = confusion_matrix(
        actual,
        predicted,
        labels=["BENIGN", "ATTACK"]
    ).ravel()

    accuracy = accuracy_score(actual, predicted)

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

    fpr = fp / (fp + tn) if (fp + tn) else 0

    results.append({
        "Capture": capture,
        "Total Records": len(group),
        "Actual Attacks": (actual == "ATTACK").sum(),
        "Detected Attacks": tp,
        "Missed Attacks": fn,
        "False Positives": fp,
        "Accuracy": accuracy,
        "Attack Precision": precision,
        "Attack Recall": recall,
        "Attack F1": f1,
        "False Positive Rate": fpr
    })

    print("\nCapture:", capture)
    print("Total records:", len(group))
    print("Actual attacks:", (actual == "ATTACK").sum())
    print("Detected attacks:", tp)
    print("Missed attacks:", fn)
    print("False positives:", fp)
    print("Attack precision:", round(precision, 4))
    print("Attack recall:", round(recall, 4))
    print("Attack F1-score:", round(f1, 4))
    print("False positive rate:", round(fpr, 6))

results_df = pd.DataFrame(results)

results_df.to_csv(output_path, index=False)

print("\nCapture-wise evaluation saved at:")
print(output_path)

print("\nCAPTURE-WISE EVALUATION COMPLETED!")