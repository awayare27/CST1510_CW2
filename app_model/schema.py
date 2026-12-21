def create_user_table(conn):   #Create the users table if it is not there yet.
    
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role          TEXT DEFAULT 'user'
        )
    """)
    conn.commit()


def create_incidents_table(conn):  #Create the incidents table if it does not exist yet.
    
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id          TEXT UNIQUE,
            vendor          TEXT,
            product         TEXT,
            incident_name   TEXT NOT NULL,
            date_added      TEXT,
            due_date        TEXT,
            ransomware_use  TEXT,
            description     TEXT,
            alert_threshold INTEGER NOT NULL DEFAULT 50,
            status          TEXT NOT NULL DEFAULT 'Open'
        )
    """)
    conn.commit()


def create_all_tables(conn):      #Create all required database tables in one call.
   
    create_user_table(conn)
    create_incidents_table(conn)
