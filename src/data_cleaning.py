from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

input_path = project_path / "data" / "raw" / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"

output_path = project_path / "data" / "processed" / "cleaned_ddos_data.csv"

print("Loading original dataset...")

df = pd.read_csv(input_path)

df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()

original_rows = len(df)

print("\nOriginal rows:", original_rows)

print("\nRemoving duplicate records...")

df = df.drop_duplicates()

print("Rows after duplicate removal:", len(df))

print("\nReplacing infinite values...")

df = df.replace([np.inf, -np.inf], np.nan)

print("\nRemoving records with invalid flow duration...")

invalid_duration = df["Flow Duration"] < 0

print("Invalid records:", invalid_duration.sum())

df = df[~invalid_duration].copy()

print("\nHandling invalid IAT values...")

iat_columns = [
    "Flow IAT Min",
    "Fwd IAT Min"
]

for column in iat_columns:
    count = (df[column] < 0).sum()
    df.loc[df[column] < 0, column] = np.nan
    print(column, "values converted:", count)

print("\nFilling missing numerical values...")

numeric_columns = df.select_dtypes(include=np.number).columns

for column in numeric_columns:
    median_value = df[column].median()
    df[column] = df[column].fillna(median_value)

print("\nFinal missing values:", df.isnull().sum().sum())

print("\nSaving finalized cleaned dataset...")

df.to_csv(output_path, index=False)

print("\nFINAL CLEANING SUMMARY")
print("Original rows:", original_rows)
print("Final rows:", len(df))
print("Columns:", len(df.columns))
print("\nAttack distribution:")
print(df["Label"].value_counts())

print("\nFinal dataset saved at:", output_path)