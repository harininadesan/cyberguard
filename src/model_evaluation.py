import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

df = pd.read_csv("reports/incident_triage_results.csv")

actual = df["Label"].eq("ATTACK")

rf_prediction = df["RF_Prediction"].eq("ATTACK")

combined_prediction = df["Alert_Category"].ne("NO_ALERT")


def evaluate_model(name, actual, predicted):

    tn, fp, fn, tp = confusion_matrix(
        actual,
        predicted,
        labels=[False, True]
    ).ravel()

    results = {
        "Model": name,
        "Accuracy": round(accuracy_score(actual, predicted), 4),
        "Precision": round(precision_score(actual, predicted, zero_division=0), 4),
        "Recall": round(recall_score(actual, predicted, zero_division=0), 4),
        "F1_Score": round(f1_score(actual, predicted, zero_division=0), 4),
        "True_Negatives": tn,
        "False_Positives": fp,
        "False_Negatives": fn,
        "True_Positives": tp,
        "False_Positive_Rate": round(
            fp / (fp + tn), 4
        )
    }

    return results


rf_results = evaluate_model(
    "Random Forest",
    actual,
    rf_prediction
)

combined_results = evaluate_model(
    "Combined Detection",
    actual,
    combined_prediction
)

evaluation_df = pd.DataFrame([
    rf_results,
    combined_results
])

evaluation_df.to_csv(
    "reports/model_evaluation_results.csv",
    index=False
)

print("\nMODEL EVALUATION COMPLETED")

print("\n", evaluation_df.to_string(index=False))

print("\nREPORT SAVED:")
print("reports/model_evaluation_results.csv")