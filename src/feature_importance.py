from pathlib import Path
import pandas as pd
import joblib
import matplotlib.pyplot as plt

project_path = Path(__file__).resolve().parents[1]

model_path = project_path / "reports" / "random_forest_model.pkl"

output_folder = project_path / "reports" / "feature_importance"

output_folder.mkdir(parents=True, exist_ok=True)

print("Loading trained Random Forest model...")

model = joblib.load(model_path)

classifier = model.named_steps["classifier"]

feature_names = model.feature_names_in_

importance_values = classifier.feature_importances_

importance_df = pd.DataFrame({
    "Feature": feature_names,
    "Importance": importance_values
})

importance_df = importance_df.sort_values(
    by="Importance",
    ascending=False
)

print("\nTOP 15 IMPORTANT FEATURES")

print(importance_df.head(15).to_string(index=False))

importance_df.to_csv(
    output_folder / "feature_importance.csv",
    index=False
)

plt.figure(figsize=(10, 7))

top_features = importance_df.head(15).sort_values(
    by="Importance"
)

plt.barh(
    top_features["Feature"],
    top_features["Importance"]
)

plt.title("Random Forest - Top 15 Feature Importance")
plt.xlabel("Importance Score")
plt.ylabel("Network Features")

plt.tight_layout()

plt.savefig(
    output_folder / "top_15_features.png"
)

plt.close()

print("\nFeature importance report saved successfully!")

print("Location:", output_folder)