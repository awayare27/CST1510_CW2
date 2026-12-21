import streamlit as st
import pandas as pd

# Protect the page so unauthenticated users cannot inspect data
from app_model.session import require_login
from app_model.db import connect_database
from app_model.schema import create_all_tables
from app_model.records import get_all_incidents, incidents_to_dataframe
from load_data import RAW_FILE, load_incidents_from_csv

# Page configuration and login guard
st.set_page_config(page_title="Data Explorer", layout="wide")
require_login()

st.title("Data Explorer")
st.write("Review imported vulnerability records and stored SQLite incidents.")

# ---- Section 1: Raw CSV preview --------------------------------------------
st.subheader("Raw CSV Snapshot")
if RAW_FILE.exists():
    raw_df = pd.read_csv(RAW_FILE)
    st.caption(f"Rows in CSV: {len(raw_df)} | Columns: {len(raw_df.columns)}")
    st.dataframe(raw_df.head(100), use_container_width=True)
else:
    st.warning("DATA/raw.csv was not found.")

# ---- Section 2: SQLite incidents table preview -----------------------------
st.subheader("SQLite Incidents Table")
conn = connect_database()
create_all_tables(conn)
try:
    incidents = get_all_incidents(conn, limit=500)
finally:
    conn.close()

db_df = incidents_to_dataframe(incidents)
st.caption(f"Rows loaded in SQLite: {len(db_df)}")
if not db_df.empty:
    st.dataframe(db_df.head(100), use_container_width=True)
else:
    st.info("No rows in SQLite yet.")

# ---- Section 3: Quick re-sync button ---------------------------------------
if st.button("Sync New CSV Rows to SQLite"):
    conn = connect_database()
    create_all_tables(conn)
    try:
        added = load_incidents_from_csv(conn, RAW_FILE)
    finally:
        conn.close()
    st.success(f"Added {added} new incident(s) without duplicating existing CVEs.")
    st.rerun()
