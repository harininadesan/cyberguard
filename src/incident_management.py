import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATABASE_PATH = os.path.join(
    BASE_DIR,
    "data",
    "incident_management.db"
)


def initialize_database():

    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT UNIQUE,
            capture TEXT,
            destination_port TEXT,
            rf_prediction TEXT,
            attack_probability REAL,
            severity TEXT,
            priority_score REAL,
            detection_evidence TEXT,
            recommended_action TEXT,
            status TEXT DEFAULT 'Open',
            investigation_notes TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incident_history (
            history_id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER,
            old_status TEXT,
            new_status TEXT,
            note TEXT,
            changed_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (incident_id)
                REFERENCES incidents (incident_id)
        )
    """)

    connection.commit()
    connection.close()

    print("Incident Management database initialized!")
    print(f"Database location: {DATABASE_PATH}")


if __name__ == "__main__":
    initialize_database()