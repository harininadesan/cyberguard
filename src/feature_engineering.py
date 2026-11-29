from pathlib import Path
import pandas as pd
from sklearn.model_selection import train_test_split

project_path = Path(__file__).resolve().parents[1]

input_path = project_path / "data" / "processed" / "model_ready_data.csv"

output_folder = project_path / "data" / "processed" / "splits"

output_folder.mkdir(parents=True, exist_ok=True)

print("Loading model-ready dataset...")

df = pd.read_csv(input_path)

X = df.drop(columns=["Label"])
y = df["Label"]

print("\nCreating training and testing split...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

train_data = X_train.copy()
train_data["Label"] = y_train

test_data = X_test.copy()
test_data["Label"] = y_test

train_data.to_csv(output_folder / "train_data.csv", index=False)

test_data.to_csv(output_folder / "test_data.csv", index=False)

print("\nFINAL DATA SPLIT")

print("Training records:", len(train_data))
print("Testing records:", len(test_data))

print("\nTraining class distribution:")
print(y_train.value_counts())

print("\nTesting class distribution:")
print(y_test.value_counts())

print("\nMissing values in training data:", X_train.isnull().sum().sum())
print("Missing values in testing data:", X_test.isnull().sum().sum())

print("\nTraining and testing datasets saved successfully!")
print("Location:", output_folder)