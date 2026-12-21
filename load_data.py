from pathlib import Path
import pandas as pd
from app_model.db import connect_database
from app_model.schema import create_all_tables

# Path to the cleaned CSV created by fetch_data.py
RAW_FILE = Path(__file__).parent / "DATA" / "raw.csv"

def load_incidents_from_csv(conn, csv_path=RAW_FILE):
    """Read rows from DATA/raw.csv and insert new incidents into SQLite."""
    if not csv_path.exists():
        print(f"CSV file not found at {csv_path}. Run fetch_data.py first.")
        return 0

    df = pd.read_csv(csv_path)

    # Normalize column names just in case
    df.columns = [col.strip() for col in df.columns]

    # Ensure required columns exist before inserting
    if "cve_id" not in df.columns or "incident_name" not in df.columns:
        print("CSV is missing required columns ('cve_id' or 'incident_name').")
        return 0

    # Replace NaN values with None so SQLite stores NULL cleanly instead of 'nan'
    df = df.where(pd.notna(df), None)

    cur = conn.cursor()
    inserted_count= 0

    for _, row in df.iterrows():
        cve_id = row.get("cve_id")
        incident_name = row.get("incident_name")

        # Skip incomplete rows without a CVE ID or incident name
        if not cve_id or not incident_name:
            continue

        # Assign a simple default alert threshold based on known ransomware use
        ransomware_val = str(row.get("ransomware_use") or "").strip().lower()
        default_threshold = 80 if ransomware_val == "known" else 50
        default_status = "ESCALATED" if ransomware_val == "known" else "Open"

        # INSERT OR IGNORE avoids creating duplicates if this CVE is already in the table
        cur.execute(
            """
            INSERT OR IGNORE INTO incidents (
                cve_id,
                vendor,
                product,
                incident_name,
                date_added,
                due_date,
                ransomware_use,
                description,
                alert_threshold,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(cve_id).strip(),
                row.get("vendor"),
                row.get("product"),
                str(incident_name).strip(),
                row.get("date_added"),
                row.get("due_date"),
                row.get("ransomware_use"),
                row.get("description"),
                default_threshold,
                default_status,
            ),
        )
        # rowcount is 1 when inserted, 0 when ignored due to duplicate cve_id
        if cur.rowcount > 0:
            inserted_count += 1

    conn.commit()
    return inserted_count


if __name__ == "__main__":
    # 1. Connect to DATA/app.db (creates the file and DATA folder if needed)
    conn = connect_database()
    try:
        # 2. Make sure users and incidents tables exist
        create_all_tables(conn)

        # 3. Load incidents from DATA/raw.csv into the database
        added = load_incidents_from_csv(conn, RAW_FILE)
        print(f"Loaded {added} new incidents into DATA/app.db.")
    finally:
        # 4. Always close the database connection cleanly
        conn.close()
v
