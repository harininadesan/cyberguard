from pathlib import Path
import joblib

project_path = Path(__file__).resolve().parents[1]

model_path = (
    project_path
    / "reports"
    / "multi_attack_random_forest_model.pkl"
)

model_data = joblib.load(model_path)

print("MODEL TYPE:", type(model_data))

if isinstance(model_data, dict):
    print("\nAvailable keys:", model_data.keys())

    for key, value in model_data.items():
        print("\nKey:", key)
        print("Type:", type(value))

else:
    print("\nModel parameters:")
    print(model_data.get_params())

    print("\nExpected features:")
    print(len(model_data.feature_names_in_))
    print(list(model_data.feature_names_in_))