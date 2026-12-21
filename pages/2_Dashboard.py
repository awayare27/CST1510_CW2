import streamlit as st
import matplotlib.pyplot as plt

# Protect this page so unauthenticated users are stopped before seeing data
from app_model.session import require_login
from app_model.db import connect_database
from app_model.schema import create_all_tables
from app_model.records import (
    get_all_incidents,
    incidents_to_dataframe,
    update_incident_status,
)

# Page setup and login guard
st.set_page_config(page_title="Incident Dashboard", layout="wide")
require_login()

st.title("Security Incident Dashboard")
st.write("Monitor, filter, score, and escalate live security incidents from SQLite.")

# Load incidents from DATA/app.db
conn = connect_database()
create_all_tables(conn)
try:
    incidents = get_all_incidents(conn, limit=500)
finally:
    conn.close()

if not incidents:
    st.warning("No incidents found in DATA/app.db. Run fetch_data.py and load_data.py first.")
    st.stop()

# Convert SecurityIncident objects into a DataFrame for filtering and charts
df = incidents_to_dataframe(incidents)

# ---- Top KPI metrics -------------------------------------------------------
total_count = len(df)
escalated_count = int((df["status"].str.upper() == "ESCALATED").sum())
ransomware_count = int((df["ransomware_use"].str.lower() == "known").sum())
high_risk_count = int((df["risk_score"] >= 65).sum())

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Incidents", total_count)
col2.metric("Escalated", escalated_count)
col3.metric("Known Ransomware", ransomware_count)
col4.metric("High Risk (65+)", high_risk_count)

# ---- Filters & search ------------------------------------------------------
st.subheader("Filter Incidents")
filter_col1, filter_col2, filter_col3 = st.columns(3)

status_options = ["All"] + sorted(df["status"].dropna().unique().tolist())
chosen_status = filter_col1.selectbox("Status", status_options)

min_score = filter_col2.slider("Minimum Risk Score", 0, 100, 0)
search_text = filter_col3.text_input("Search CVE, vendor, product, or name").strip().lower()

only_high_risk = st.checkbox("Show only high-risk incidents")

filtered_df = df.copy()
if chosen_status != "All":
    filtered_df = filtered_df[filtered_df["status"] == chosen_status]

filtered_df = filtered_df[filtered_df["risk_score"] >= min_score]

if only_high_risk:
    filtered_df = filtered_df[filtered_df["risk_score"] >= 65]

if search_text:
    mask = (
        filtered_df["cve_id"].astype(str).str.lower().str.contains(search_text, na=False)
        | filtered_df["vendor"].astype(str).str.lower().str.contains(search_text, na=False)
        | filtered_df["product"].astype(str).str.lower().str.contains(search_text, na=False)
        | filtered_df["incident_name"].astype(str).str.lower().str.contains(search_text, na=False)
    )
    filtered_df = filtered_df[mask]

st.write(f"Showing **{len(filtered_df)}** matching incidents.")
st.dataframe(filtered_df, use_container_width=True)

# ---- Visual breakdown (Matplotlib) -----------------------------------------
st.subheader("Top Vendors in Filtered View")
if not filtered_df.empty:
    top_vendors = filtered_df["vendor"].value_counts().head(8)
    fig, ax = plt.subplots()
    top_vendors.plot(kind="barh", ax=ax)
    ax.invert_yaxis()
    ax.set_xlabel("Incident Count")
    ax.set_ylabel("Vendor")
    ax.set_title("Top Vendors by Incident Volume")
    st.pyplot(fig)
    plt.close(fig)

# ---- Quick escalation action (persists to SQLite + audit trail) -----------
st.subheader("Quick Triage Action")
cve_choices = filtered_df["cve_id"].dropna().tolist() if not filtered_df.empty else []

if cve_choices:
    selected_cve = st.selectbox("Select CVE ID to update", cve_choices)
    new_status = st.selectbox("New status", ["ESCALATED", "Open", "Resolved"])

    if st.button("Update Incident Status"):
        analyst_name = st.session_state.get("username", "analyst")
        conn = connect_database()
        try:
            updated = update_incident_status(conn, selected_cve, new_status, analyst=analyst_name)
        finally:
            conn.close()

        if updated:
            st.success(f"Updated {selected_cve} to {new_status} (by {analyst_name}).")
            st.rerun()
        else:
            st.error("Could not update that incident.")
