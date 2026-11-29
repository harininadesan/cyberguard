import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATABASE_PATH = os.path.join(
    BASE_DIR, "data", "incident_management.db"
)

VALID_STATUSES = ["Open", "Investigating", "Resolved"]


def connect_database():
    return sqlite3.connect(DATABASE_PATH)


def view_incidents():

    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT incident_id, alert_id, severity, priority_score, status
        FROM incidents
        ORDER BY priority_score DESC
    """)

    incidents = cursor.fetchall()
    connection.close()

    print("\n========== INCIDENT LIST ==========")

    for incident in incidents:
        print(
            f"ID: {incident[0]} | "
            f"Alert: {incident[1]} | "
            f"Priority: {incident[2]} ({incident[3]}) | "
            f"Status: {incident[4]}"
        )

    if not incidents:
        print("No incidents found.")


def update_incident():

    view_incidents()

    incident_id = input("\nEnter Incident ID: ").strip()

    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT status FROM incidents WHERE incident_id = ?",
        (incident_id,)
    )

    result = cursor.fetchone()

    if result is None:
        print("Incident not found.")
        connection.close()
        return

    old_status = result[0]

    print("\nAvailable statuses:")
    for status in VALID_STATUSES:
        print(status)

    new_status = input("\nEnter new status: ").strip().title()

    if new_status not in VALID_STATUSES:
        print("Invalid status.")
        connection.close()
        return

    note = input("Enter investigation note: ").strip()

    cursor.execute("""
        UPDATE incidents
        SET status = ?,
            investigation_notes =
                CASE
                    WHEN investigation_notes = '' THEN ?
                    ELSE investigation_notes || char(10) || ?
                END,
            updated_at = CURRENT_TIMESTAMP
        WHERE incident_id = ?
    """, (new_status, note, note, incident_id))

    if old_status != new_status:
        cursor.execute("""
            INSERT INTO incident_history (
                incident_id,
                old_status,
                new_status,
                note
            )
            VALUES (?, ?, ?, ?)
        """, (incident_id, old_status, new_status, note))

    connection.commit()
    connection.close()

    print("\nIncident updated successfully!")


def view_history():

    incident_id = input("\nEnter Incident ID: ").strip()

    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT old_status, new_status, note, changed_at
        FROM incident_history
        WHERE incident_id = ?
        ORDER BY history_id
    """, (incident_id,))

    history = cursor.fetchall()
    connection.close()

    print("\n========== INCIDENT HISTORY ==========")

    if not history:
        print("No status change history found.")
        return

    for item in history:
        print(f"From: {item[0]} | To: {item[1]}")
        print(f"Note: {item[2]}")
        print(f"Date: {item[3]}\n")


def main():

    while True:

        print("\n===== INCIDENT MANAGEMENT =====")
        print("1. View Incidents")
        print("2. Update Incident")
        print("3. View Incident History")
        print("4. Exit")

        choice = input("\nChoose an option: ").strip()

        if choice == "1":
            view_incidents()

        elif choice == "2":
            update_incident()

        elif choice == "3":
            view_history()

        elif choice == "4":
            print("Incident Management closed.")
            break

        else:
            print("Invalid choice. Try again.")


if __name__ == "__main__":
    main()