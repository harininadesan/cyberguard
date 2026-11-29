from pathlib import Path
import pandas as pd

project_path = Path(__file__).resolve().parents[1]

folder = project_path / "data" / "processed" / "multi_attack"

files = [
    "training_data.csv",
    "testing_data.csv"
]

for filename in files:

    input_path = folder / filename

    output_path = folder / filename.replace(
        ".csv",
        "_cleaned.csv"
    )

    print("\nLoading:", filename)

    df = pd.read_csv(input_path)

    original_rows = len(df)

    print("Original records:", original_rows)

    df = df.drop_duplicates().copy()

    removed_rows = original_rows - len(df)

    print("Duplicate records removed:", removed_rows)
    print("Remaining records:", len(df))

    print("\nClass distribution:")
    print(df["Label"].value_counts())

    df.to_csv(output_path, index=False)

    print("\nSaved:", output_path)

print("\nDuplicate removal completed!")