from pathlib import Path
import pandas as pd
from sklearn.metrics import confusion_matrix, classification_report

project_path = Path(__file__).resolve().parents[1]

input_path = (
    project_path
    / "reports"
    / "combined_detection_results.csv"
)

df = pd.read_csv(input_path)

df["Actual"] = (
    df["Label"] != "BENIGN"
).astype(int)

df["Predicted"] = (
    df["Alert_Category"] != "NO_ALERT"
).astype(int)

print("\nCOMBINED DETECTION EVALUATION")

tn, fp, fn, tp = confusion_matrix(
    df["Actual"],
    df["Predicted"],
    labels=[0, 1]
).ravel()

print("\nOVERALL RESULTS")

print("Total records:", len(df))
print("Actual attacks:", df["Actual"].sum())
print("Total alerts:", df["Predicted"].sum())

print("True Positives:", tp)
print("False Positives:", fp)
print("False Negatives:", fn)
print("True Negatives:", tn)

print("\nClassification Report")

print(
    classification_report(
        df["Actual"],
        df["Predicted"],
        labels=[0, 1],
        target_names=["BENIGN", "ATTACK"],
        zero_division=0
    )
)

print("\nRESULTS BY CAPTURE")

for capture in df["Capture"].unique():

    capture_df = df[df["Capture"] == capture]

    tn, fp, fn, tp = confusion_matrix(
        capture_df["Actual"],
        capture_df["Predicted"],
        labels=[0, 1]
    ).ravel()

    print("\nCapture:", capture)
    print("Actual attacks:", capture_df["Actual"].sum())
    print("True Positives:", tp)
    print("False Positives:", fp)
    print("False Negatives:", fn)
    print("True Negatives:", tn)

print("\nRESULTS BY ALERT CATEGORY")

for category in df["Alert_Category"].unique():

    category_df = df[
        df["Alert_Category"] == category
    ]

    print("\nCategory:", category)
    print("Total records:", len(category_df))
    print("Actual attacks:", category_df["Actual"].sum())
    print("Actual benign:", (category_df["Actual"] == 0).sum())

print("\nCOMBINED EVALUATION COMPLETED!")