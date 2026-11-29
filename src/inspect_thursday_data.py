from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

files = [
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv"
]

for filename in files:

    data_path = project_path / "data" / "raw" / filename

    print("\n" + "=" * 60)
    print("DATASET:", filename)
    print("=" * 60)

    df = pd.read_csv(data_path)

    df.columns = df.columns.str.strip()
    df["Label"] = df["Label"].astype(str).str.strip()

    numeric_df = df.select_dtypes(include=np.number)

    print("\nRows:", df.shape[0])
    print("Columns:", df.shape[1])

    print("\nAttack Distribution:")
    print(df["Label"].value_counts())

    print("\nMissing Values:", df.isnull().sum().sum())
    print("Infinite Values:", np.isinf(numeric_df).sum().sum())

print("\nThursday dataset inspection completed!")