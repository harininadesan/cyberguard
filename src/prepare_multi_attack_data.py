from pathlib import Path
import pandas as pd
import numpy as np
import joblib

project_path = Path(__file__).resolve().parents[1]

raw_folder = project_path / "data" / "raw"
output_folder = project_path / "data" / "processed" / "multi_attack"

output_folder.mkdir(parents=True, exist_ok=True)

train_output = output_folder / "training_data.csv"
test_output = output_folder / "testing_data.csv"

model_path = project_path / "reports" / "random_forest_model.pkl"

train_files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
]

test_files = [
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv"
]

print("Loading existing model feature names...")

model = joblib.load(model_path)
feature_names = list(model.feature_names_in_)

print("Required features:", len(feature_names))

if train_output.exists():
    train_output.unlink()

if test_output.exists():
    test_output.unlink()


def process_files(files, output_path, is_training):

    first_chunk = True

    for filename in files:

        file_path = raw_folder / filename

        print("\nProcessing:", filename)

        total_rows = 0
        saved_rows = 0

        for chunk in pd.read_csv(file_path, chunksize=100000):

            chunk.columns = chunk.columns.str.strip()
            chunk["Label"] = chunk["Label"].astype(str).str.strip()

            X = chunk[feature_names].copy()

            numeric_columns = X.select_dtypes(
                include=np.number
            ).columns

            X[numeric_columns] = X[numeric_columns].replace(
                [np.inf, -np.inf],
                np.nan
            )

            for column in [
                "Init_Win_bytes_forward",
                "Init_Win_bytes_backward"
            ]:
                X.loc[X[column] == -1, column] = np.nan

            labels = chunk["Label"].apply(
                lambda value: "BENIGN"
                if value == "BENIGN"
                else "ATTACK"
            )

            result = X.copy()
            result["Label"] = labels
            result["Capture"] = filename

            total_rows += len(result)

            if is_training:

                benign = result[result["Label"] == "BENIGN"]
                attacks = result[result["Label"] == "ATTACK"]

                benign_sample = benign.sample(
                    frac=0.20,
                    random_state=42
                )

                result = pd.concat(
                    [benign_sample, attacks]
                )

            result.to_csv(
                output_path,
                mode="w" if first_chunk else "a",
                header=first_chunk,
                index=False
            )

            first_chunk = False
            saved_rows += len(result)

        print("Original rows:", total_rows)
        print("Saved rows:", saved_rows)

    print("\nSaved dataset:", output_path)


print("\nPreparing training dataset...")

process_files(
    train_files,
    train_output,
    True
)

print("\nPreparing independent testing dataset...")

process_files(
    test_files,
    test_output,
    False
)

print("\nMULTI-ATTACK DATA PREPARATION COMPLETED!")