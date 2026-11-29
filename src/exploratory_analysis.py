from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

file_path = project_path / "data" / "processed" / "cleaned_ddos_data.csv"

print("Loading finalized cleaned dataset...")

df = pd.read_csv(file_path)

print("\nDataset Shape:")
print("Rows:", df.shape[0])
print("Columns:", df.shape[1])

print("\nMissing Values:")
print(df.isnull().sum().sum())

print("\nDuplicate Records:")
print(df.duplicated().sum())

numeric_df = df.select_dtypes(include=np.number)

print("\nInfinite Values:")
print(np.isinf(numeric_df).sum().sum())

print("\nInvalid Flow Duration Records:")
print((df["Flow Duration"] < 0).sum())

print("\nNegative IAT Values:")
print("Flow IAT Min:", (df["Flow IAT Min"] < 0).sum())
print("Fwd IAT Min:", (df["Fwd IAT Min"] < 0).sum())

print("\nTCP Window Sentinel Values:")
print("Forward:", (df["Init_Win_bytes_forward"] == -1).sum())
print("Backward:", (df["Init_Win_bytes_backward"] == -1).sum())

print("\nFinal Attack Distribution:")
print(df["Label"].value_counts())

print("\nFinal verification completed!")