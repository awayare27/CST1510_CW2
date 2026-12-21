import streamlit as st

from app_model.db import connect_database
from app_model.schema import create_all_tables
from app_model.users import register_user, login_user
from app_model.session import init_session, log_in, log_out, require_login

# Page header for the Security Incident Console
st.set_page_config(page_title="Security Incident Console", layout="wide")
st.title("Security Incident Console")
st.header("Welcome to Security Incident Console.")
st.write(
    "This app lets non-technical colleagues monitor and report security incidents without touching code."
)

# Make sure session keys exist before reading them
init_session()

# Open SQLite connection and ensure users + incidents tables exist
conn = connect_database()
create_all_tables(conn)

# Sidebar logout button when an analyst is signed in
if st.session_state["logged_in"]:
    if st.sidebar.button("Log out"):
        log_out()
        st.rerun()

# ---- Registration and Login (only shown while logged out) ------------------
if not st.session_state["logged_in"]:
    tab_login, tab_register = st.tabs(["Log in", "Register"])

    with tab_login:
        with st.form("login_form"):
            analyst = st.text_input("Analyst name")
            passcode = st.text_input("Passcode", type="password")
            login_submitted = st.form_submit_button("Log in")

        if login_submitted:
            ok, message, role = login_user(conn, analyst, passcode)
            if ok:
                # Save the authenticated analyst in Streamlit session_state
                log_in(analyst.strip(), role)
                st.success(message)
                st.rerun()
            else:
                st.error(message)

    with tab_register:
        with st.form("register_form"):
            new_analyst = st.text_input("Choose an analyst name")
            new_passcode = st.text_input("Choose a passcode", type="password")
            register_submitted = st.form_submit_button("Register")

        if register_submitted:
            ok, message = register_user(conn, new_analyst, new_passcode)
            if ok:
                st.success(message)
            else:
                st.error(message)

# Close connection for this rerun after auth checks finish
conn.close()

# Stop the rest of Home from showing until authenticated
require_login()

# ---- Authenticated Home Overview -------------------------------------------
st.success(f"Incident console unlocked for {st.session_state['username']}.")
st.write("Use the sidebar pages to inspect raw data, triage incidents, manage records, or ask AI.")
