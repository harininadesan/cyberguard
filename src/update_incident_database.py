import sqlite3

DATABASE_PATH = "data/incident_management.db"

new_columns = [
    "incident_title",
    "description",
    "source_ip",
    "destination_ip",
    "incident_category",
    "incident_source"
]

connection = sqlite3.connect(DATABASE_PATH)
cursor = connection.cursor()

existing_columns = [
    column[1]
    for column in cursor.execute(
        "PRAGMA table_info(incidents)"
    ).fetchall()
]

for column in new_columns:

    if column not in existing_columns:

        cursor.execute(
            f"ALTER TABLE incidents ADD COLUMN {column} TEXT"
        )

        print(f"Added column: {column}")

    else:
        print(f"Already exists: {column}")

cursor.execute("""
    UPDATE incidents
    SET incident_source = 'ML'
    WHERE incident_source IS NULL
""")

connection.commit()

print("\nDATABASE UPDATE COMPLETED")

print("\nUPDATED INCIDENT TABLE:")

for column in cursor.execute(
    "PRAGMA table_info(incidents)"
).fetchall():

    print(column[1])

connection.close()