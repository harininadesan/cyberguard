from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

file_path = project_path / "data" / "raw" / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"

print("Loading complete dataset...")

df = pd.read_csv(file_path)

df.columns = df.columns.str.strip()

print("\nDataset loaded successfully!")

print("\nDataset Shape:")
print("Rows:", df.shape[0])
print("Columns:", df.shape[1])

print("\nAttack Distribution:")
print(df["Label"].astype(str).str.strip().value_counts())

print("\nMissing Values:")
print(df.isnull().sum()[df.isnull().sum() > 0])

print("\nDuplicate Records:")
print(df.duplicated().sum())

numeric_df = df.select_dtypes(include=np.number)

print("\nInfinite Values:")
print(np.isinf(numeric_df).sum().sum())