from pathlib import Path
import pandas as pd
from sklearn.metrics import confusion_matrix, classification_report

project_path = Path(__file__).resolve().parents[1]

input_path = project_path / "reports" / "rule_engine_results.csv"

df = pd.read_csv(input_path)

df["Actual"] = (df["Label"] != "BENIGN").astype(int)

df["Predicted"] = (
    df["Alert_Status"] == "REVIEW_REQUIRED"
).astype(int)

print("\nRULE ENGINE EVALUATION")

for capture in df["Capture"].unique():

    capture_df = df[df["Capture"] == capture]

    actual = capture_df["Actual"]
    predicted = capture_df["Predicted"]

    tn, fp, fn, tp = confusion_matrix(
        actual,
        predicted,
        labels=[0, 1]
    ).ravel()

    print("\nCapture:", capture)
    print("Total records:", len(capture_df))
    print("Actual attacks:", actual.sum())
    print("Investigation indicators:", predicted.sum())
    print("True Positives:", tp)
    print("False Positives:", fp)
    print("False Negatives:", fn)
    print("True Negatives:", tn)

    print("\nClassification Report:")

    print(
        classification_report(
            actual,
            predicted,
            labels=[0, 1],
            target_names=["BENIGN", "ATTACK"],
            zero_division=0
        )
    )

print("\nRULE ENGINE EVALUATION COMPLETED!")