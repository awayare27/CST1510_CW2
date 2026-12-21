import streamlit as st
from pathlib import Path

# Protect the page so unauthenticated visitors cannot modify records
from app_model.session import require_login
from app_model.db import connect_database
from app_model.schema import create_all_tables
from app_model.records import (
    SecurityIncident,
    create_incident,
    get_all_incidents,
    incidents_to_dataframe,
    update_incident_status,
    delete_incident,
    ensure_audit_column,
    TABLE,
)
from load_data import load_incidents_from_csv, RAW_FILE

# Page setup and login guard
st.set_page_config(page_title="Manage Incidents", layout="wide")
require_login()

st.title("Manage Security Incidents")
st.write("Create new incident entries, tune alert thresholds, resolve or delete records, and sync CSV imports.")

# Load existing incidents from SQLite
conn = connect_database()
create_all_tables(conn)
ensure_audit_column(conn)
try:
    incidents = get_all_incidents(conn, limit=500)
finally:
    conn.close()

tab_create, tab_edit, tab_sync = st.tabs(["Report Incident", "Edit / Delete", "Sync CSV"])

# ---- Tab 1: Create a new security incident ---------------------------------
with tab_create:
    st.subheader("Report a New Security Incident")
    with st.form("create_incident_form"):
        cve_id = st.text_input("Incident / CVE ID (e.g., INC-2026-01 or CVE-2026-0001)").strip()
        incident_name = st.text_input("Incident Title").strip()
        col_a, col_b = st.columns(2)
        vendor = col_a.text_input("Vendor / Team", value="Internal").strip()
        product = col_b.text_input("Affected System / Product", value="Endpoint").strip()

        col_c, col_d = st.columns(2)
        ransomware_use = col_c.selectbox("Known Ransomware Campaign Use", ["Unknown", "Known"])
        alert_threshold = col_d.slider("Alert Threshold", 0, 100, 60)

        status = st.selectbox("Initial Status", ["Open", "ESCALATED", "Resolved"])
        description = st.text_area("Notes / Summary")
        submitted = st.form_submit_button("Save Incident")

    if submitted:
        if not cve_id or not incident_name:
            st.error("Please provide both an Incident/CVE ID and an Incident Title.")
        else:
            analyst_name = st.session_state.get("username", "analyst")
            # Build a SecurityIncident object using your OOP class
            new_incident = SecurityIncident(
                cve_id=cve_id,
                incident_name=incident_name,
                vendor=vendor,
                product=product,
                ransomware_use=ransomware_use,
                description=description,
                alert_threshold=alert_threshold,
                status=status,
                escalated_by=analyst_name if status.upper() == "ESCALATED" else "",
            )

            conn = connect_database()
            try:
                create_incident(conn, new_incident)
                st.success(f"Saved {cve_id} to SQLite.")
                st.rerun()
            except Exception as err:
                # Most commonly a duplicate cve_id due to the UNIQUE constraint
                st.error(f"Could not save incident: {err}")
            finally:
                conn.close()

# ---- Tab 2: Update threshold/status or delete an incident ------------------
with tab_edit:
    st.subheader("Update Threshold, Status, or Delete")
    if not incidents:
        st.info("No incidents available to edit.")
    else:
        cve_list = [item.cve_id for item in incidents if item.cve_id]
        selected_cve = st.selectbox("Choose an incident (CVE ID)", cve_list)

        # Find the matching SecurityIncident object to pre-fill current values
        current = next((item for item in incidents if item.cve_id == selected_cve), None)

        if current:
            new_threshold = st.slider(
                "Alert Threshold",
                0,
                100,
                int(current.alert_threshold),
                key="edit_threshold",
            )
            new_status = st.selectbox(
                "Status",
                ["Open", "ESCALATED", "Resolved"],
                index=["Open", "ESCALATED", "Resolved"].index(current.status)
                if current.status in ["Open", "ESCALATED", "Resolved"]
                else 0,
                key="edit_status",
            )

            col_save, col_delete = st.columns(2)

            if col_save.button("Save Changes"):
                analyst_name = st.session_state.get("username", "analyst")
                conn = connect_database()
                try:
                    update_incident_status(conn, selected_cve, new_status, analyst=analyst_name)
                    cur = conn.cursor()
                    cur.execute(
                        f"UPDATE {TABLE} SET alert_threshold = ? WHERE cve_id = ?",
                        (new_threshold, selected_cve),
                    )
                    conn.commit()
                finally:
                    conn.close()
                st.success(f"Updated {selected_cve}.")
                st.rerun()

            confirm_delete = col_delete.checkbox("Confirm permanent deletion")
            if col_delete.button("Delete Incident"):
                if not confirm_delete:
                    st.warning("Check 'Confirm permanent deletion' first.")
                else:
                    conn = connect_database()
                    try:
                        removed = delete_incident(conn, selected_cve)
                    finally:
                        conn.close()
                    if removed:
                        st.success(f"Deleted {selected_cve}.")
                        st.rerun()
                    else:
                        st.error("Incident could not be deleted.")

# ---- Tab 3: Sync new rows from DATA/raw.csv --------------------------------
with tab_sync:
    st.subheader("Import New Records from DATA/raw.csv")
    st.write(f"Source file: `{Path(RAW_FILE)}`")

    if st.button("Import New CSV Rows (No Duplicates)"):
        conn = connect_database()
        create_all_tables(conn)
        try:
            added = load_incidents_from_csv(conn, RAW_FILE)
        finally:
            conn.close()
        st.success(f"Imported {added} new incident(s) into DATA/app.db.")
        st.rerun()

    if incidents:
        st.dataframe(incidents_to_dataframe(incidents).head(25), use_container_width=True)
