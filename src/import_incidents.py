import sqlite3
import pandas as pd
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATABASE_PATH = os.path.join(
    BASE_DIR, "data", "incident_management.db"
)

CSV_PATH = os.path.join(
    BASE_DIR, "reports", "genai_analysis_results.csv"
)


def import_incidents():

    if not os.path.exists(CSV_PATH):
        raise FileNotFoundError("GenAI results CSV not found.")

    df = pd.read_csv(CSV_PATH)

    required_columns = [
        "Alert_ID",
        "Capture",
        "Destination_Port",
        "RF_Prediction",
        "Attack_Probability",
        "Assigned_Severity",
        "Priority_Score",
        "AI_Analysis"
    ]

    missing = [col for col in required_columns if col not in df.columns]

    if missing:
        raise ValueError(f"Missing CSV columns: {missing}")

    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    cursor.execute("PRAGMA table_info(incidents)")
    existing_columns = [column[1] for column in cursor.fetchall()]

    if "ai_analysis" not in existing_columns:
        cursor.execute(
            "ALTER TABLE incidents ADD COLUMN ai_analysis TEXT"
        )

    imported = 0

    for _, row in df.iterrows():

        cursor.execute("""
            INSERT OR IGNORE INTO incidents (
                alert_id,
                capture,
                destination_port,
                rf_prediction,
                attack_probability,
                severity,
                priority_score,
                ai_analysis,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open')
        """, (
            str(row["Alert_ID"]),
            str(row["Capture"]),
            str(row["Destination_Port"]),
            str(row["RF_Prediction"]),
            float(row["Attack_Probability"]),
            str(row["Assigned_Severity"]),
            float(row["Priority_Score"]),
            str(row["AI_Analysis"])
        ))

        if cursor.rowcount == 1:
            imported += 1

    connection.commit()

    cursor.execute("SELECT COUNT(*) FROM incidents")
    total = cursor.fetchone()[0]

    connection.close()

    print("Incident import completed!")
    print(f"New incidents imported: {imported}")
    print(f"Total incidents in database: {total}")


if __name__ == "__main__":
    import_incidents()