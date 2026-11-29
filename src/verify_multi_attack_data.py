from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

folder = project_path / "data" / "processed" / "multi_attack"

files = [
    "training_data.csv",
    "testing_data.csv"
]

for filename in files:

    path = folder / filename

    print("\n" + "=" * 50)
    print("FILE:", filename)
    print("=" * 50)

    df = pd.read_csv(path)

    print("\nDataset Shape:")
    print("Rows:", len(df))
    print("Columns:", len(df.columns))

    print("\nClass Distribution:")
    print(df["Label"].value_counts())

    print("\nCapture Distribution:")
    print(df["Capture"].value_counts())

    print("\nMissing Values:", df.isnull().sum().sum())

    numeric_df = df.select_dtypes(include=np.number)

    print("Infinite Values:", np.isinf(numeric_df).sum().sum())

    print("Duplicate Records:", df.duplicated().sum())

print("\nDataset verification completed!")