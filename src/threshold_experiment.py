from pathlib import Path
import pandas as pd
import joblib

from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

project_path = Path(__file__).resolve().parents[1]

test_path = project_path / "data" / "processed" / "multi_attack" / "testing_data_cleaned.csv"

model_path = project_path / "reports" / "multi_attack_random_forest_model.pkl"

original_model_path = project_path / "reports" / "random_forest_model.pkl"

print("Loading testing dataset...")

df = pd.read_csv(test_path)

original_model = joblib.load(original_model_path)

feature_names = list(original_model.feature_names_in_)

X_test = df[feature_names]
y_test = df["Label"]

print("\nLoading original Random Forest model...")

model = joblib.load(model_path)

print("\nCalculating prediction probabilities...")

probabilities = model.predict_proba(X_test)

attack_index = list(model.classes_).index("ATTACK")

attack_probabilities = probabilities[:, attack_index]

thresholds = [0.50, 0.40, 0.30, 0.20, 0.10]

results = []

print("\nTHRESHOLD COMPARISON")

for threshold in thresholds:

    predictions = [
        "ATTACK" if probability >= threshold else "BENIGN"
        for probability in attack_probabilities
    ]

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=["BENIGN", "ATTACK"]
    ).ravel()

    precision = precision_score(
        y_test,
        predictions,
        pos_label="ATTACK",
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        pos_label="ATTACK",
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        pos_label="ATTACK",
        zero_division=0
    )

    fpr = fp / (fp + tn)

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

results_df = pd.DataFrame(results)

output_path = project_path / "reports" / "threshold_comparison.csv"

results_df.to_csv(output_path, index=False)

print("\nResults saved at:", output_path)

print("\nTHRESHOLD EXPERIMENT COMPLETED!")