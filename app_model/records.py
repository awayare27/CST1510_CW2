import sqlite3
import pandas as pd

# Name of the SQLite table created in schema.py
TABLE = "incidents"


class SecurityIncident:
    #Represents one security incident (CVE) in the console.

    def __init__(
        self,
        cve_id,
        incident_name,
        vendor="",
        product="",
        date_added="",
        due_date="",
        ransomware_use="",
        description="",
        alert_threshold=50,
        status="Open",
        escalated_by="",
        record_id=None,
    ):
        # Store core fields and give safe defaults if data is missing
        self.record_id = record_id
        self.cve_id = cve_id
        self.incident_name = incident_name
        self.vendor = vendor or "Unknown"
        self.product = product or "Unknown"
        self.date_added = date_added or ""
        self.due_date = due_date or ""
        self.ransomware_use = ransomware_use or "Unknown"
        self.description = description or ""
        self.alert_threshold = int(alert_threshold)
        self.status = status or "Open"
        self.escalated_by = escalated_by or ""

    def risk_score(self):    #Calculate a 0-100 triage score from threshold, ransomware use, and status.
        # Half of the alert threshold sets the base score (clamped to 0-100)
        score = min(max(self.alert_threshold, 0), 100) // 2
        if self.ransomware_use.strip().lower() == "known":
            score += 35  # Known ransomware campaigns raise urgency
        if self.status.strip().upper() == "ESCALATED":
            score += 15  # Already-escalated items stay visible at the top
        return min(score, 100)

    def is_high_risk(self):     #Return True if the incident needs immediate analyst attention.
        
        return self.risk_score() >= 65 or self.status.strip().upper() == "ESCALATED"

    def escalate(self, analyst=""):     #Mark the incident as ESCALATED and optionally record who escalated it.
        
        self.status = "ESCALATED"
        if analyst:
            self.escalated_by = analyst

    def resolve(self):               #Mark the incident as Resolved.   
       
        self.status = "Resolved"

    def to_dict(self):               #Convert the incident into a dictionary for tables or forms.
        
        return {
            "id": self.record_id,
            "cve_id": self.cve_id,
            "vendor": self.vendor,
            "product": self.product,
            "incident_name": self.incident_name,
            "date_added": self.date_added,
            "due_date": self.due_date,
            "ransomware_use": self.ransomware_use,
            "alert_threshold": self.alert_threshold,
            "status": self.status,
            "escalated_by": self.escalated_by,
            "risk_score": self.risk_score(),
        }


# ---- SQLite helpers --------------------------------------------------------

def ensure_audit_column(conn):     #Add escalated_by to an existing incidents table if it is missing.
    
    cur = conn.cursor()
    cur.execute(f"PRAGMA table_info({TABLE})")
    columns = {row[1] for row in cur.fetchall()}
    if "escalated_by" not in columns:
        # Safe migration so existing DATA/app.db files do not need to be deleted
        cur.execute(f"ALTER TABLE {TABLE} ADD COLUMN escalated_by TEXT DEFAULT ''")
        conn.commit()


def row_to_incident(row):        #Turn a SQLite row tuple into a SecurityIncident object.
    
    return SecurityIncident(
        record_id=row[0],
        cve_id=row[1],
        vendor=row[2],
        product=row[3],
        incident_name=row[4],
        date_added=row[5],
        due_date=row[6],
        ransomware_use=row[7],
        description=row[8],
        alert_threshold=row[9],
        status=row[10],
        escalated_by=row[11] if len(row) > 11 else "",
    )


def get_all_incidents(conn, limit=500):      #Fetch incidents from SQLite as a list of SecurityIncident objects.
   
    ensure_audit_column(conn)
    cur = conn.cursor()
    cur.execute(
        f"""
        SELECT id, cve_id, vendor, product, incident_name, date_added, due_date,
               ransomware_use, description, alert_threshold, status,
               COALESCE(escalated_by, '')
        FROM {TABLE}
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )
    return [row_to_incident(row) for row in cur.fetchall()]


def incidents_to_dataframe(incidents):         #Turn a list of SecurityIncident objects into a pandas DataFrame.
    
    if not incidents:
        return pd.DataFrame()
    return pd.DataFrame([item.to_dict() for item in incidents])


def create_incident(conn, incident):          #INSERT a new SecurityIncident into SQLite and return its new id.
    
    ensure_audit_column(conn)
    cur = conn.cursor()
    cur.execute(
        f"""
        INSERT INTO {TABLE} (
            cve_id, vendor, product, incident_name, date_added, due_date,
            ransomware_use, description, alert_threshold, status, escalated_by
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            incident.cve_id,
            incident.vendor,
            incident.product,
            incident.incident_name,
            incident.date_added,
            incident.due_date,
            incident.ransomware_use,
            incident.description,
            incident.alert_threshold,
            incident.status,
            incident.escalated_by,
        ),
    )
    conn.commit()
    incident.record_id = cur.lastrowid
    return cur.lastrowid


def update_incident_status(conn, cve_id, new_status, analyst=""):      #UPDATE status (and escalated_by when escalating) for one CVE.
    
    ensure_audit_column(conn)
    cur = conn.cursor()
    if new_status.upper() == "ESCALATED" and analyst:
        cur.execute(
            f"UPDATE {TABLE} SET status = ?, escalated_by = ? WHERE cve_id = ?",
            (new_status, analyst, cve_id),
        )
    else:
        cur.execute(
            f"UPDATE {TABLE} SET status = ? WHERE cve_id = ?",
            (new_status, cve_id),
        )
    conn.commit()
    return cur.rowcount


def delete_incident(conn, cve_id):       #DELETE one incident by cve_id and return how many rows were removed.
  
    cur = conn.cursor()
    cur.execute(f"DELETE FROM {TABLE} WHERE cve_id = ?", (cve_id,))
    conn.commit()
    return cur.rowcount
