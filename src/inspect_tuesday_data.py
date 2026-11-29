from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

data_path = project_path / "data" / "raw" / "Tuesday-WorkingHours.pcap_ISCX.csv"

print("Loading Tuesday dataset...")

df = pd.read_csv(data_path)

df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()

print("\nDATASET INFORMATION")

print("\nRows:", df.shape[0])
print("Columns:", df.shape[1])

print("\nAttack Distribution:")
print(df["Label"].value_counts())

print("\nMissing Values:", df.isnull().sum().sum())

numeric_df = df.select_dtypes(include=np.number)

print("Infinite Values:", np.isinf(numeric_df).sum().sum())

print("\nTuesday dataset inspection completed!")