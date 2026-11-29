from pathlib import Path
import pandas as pd
import numpy as np

project_path = Path(__file__).resolve().parents[1]

filename = "Friday-WorkingHours-Morning.pcap_ISCX.csv"

data_path = project_path / "data" / "raw" / filename

print("Loading Friday morning dataset...")

df = pd.read_csv(data_path)

df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()

print("\nDataset Shape:")
print("Rows:", df.shape[0])
print("Columns:", df.shape[1])

print("\nAttack Distribution:")
print(df["Label"].value_counts())

numeric_df = df.select_dtypes(include=np.number)

print("\nMissing Values:", df.isnull().sum().sum())
print("Infinite Values:", np.isinf(numeric_df).sum().sum())

portscan_path = project_path / "data" / "raw" / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"

print("\nPortScan Dataset Available:", portscan_path.exists())

print("\nFriday inspection completed!")