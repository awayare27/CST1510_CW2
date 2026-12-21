import pandas as pd

# AI helpers and fake client tests
from app_model.ai import ask_ai, build_data_summary

# Database and schema helpers
from app_model.db import connect_database
from app_model.schema import create_all_tables

# SecurityIncident OOP model and SQLite helpers
from app_model.records import (
    SecurityIncident,
    create_incident,
    delete_incident,
    get_all_incidents,
    incidents_to_dataframe,
    update_incident_status,
)

# Analyst auth helpers (SQLite + bcrypt)
from app_model.users import get_user, login_user, register_user


def make_db(tmp_path):
    """Create a fresh SQLite database with users and incidents tables for testing."""
    conn = connect_database(tmp_path / "test.db")
    create_all_tables(conn)
    return conn


def make_sample_incident():
    """Return a sample SecurityIncident object for triage tests."""
    return SecurityIncident(
        cve_id="CVE-2026-0001",
        incident_name="Test Edge Gateway Bypass",
        vendor="Acme",
        product="Gateway",
        date_added="2026-01-10",
        due_date="2026-02-01",
        ransomware_use="Known",
        description="Sample incident used in automated tests.",
        alert_threshold=80,
        status="Open",
    )


# ---- users ---------------------------------------------------------------------

def test_register_then_login(tmp_path):
    # Passcode includes an uppercase letter to match your register_user rule
    conn = make_db(tmp_path)
    ok, _ = register_user(conn, "anna", "LongEnough1")
    assert ok is True

    logged_in, _, role = login_user(conn, "anna", "LongEnough1")
    assert logged_in is True
    assert role == "analyst"


def test_wrong_password_is_refused(tmp_path):
    conn = make_db(tmp_path)
    register_user(conn, "anna", "LongEnough1")
    logged_in, _, _ = login_user(conn, "anna", "WrongPass1")
    assert logged_in is False


def test_uppercase_rule_is_enforced(tmp_path):
    conn = make_db(tmp_path)
    ok, _ = register_user(conn, "anna", "alllowercase1")
    assert ok is False


def test_duplicate_username_is_refused(tmp_path):
    conn = make_db(tmp_path)
    register_user(conn, "anna", "LongEnough1")
    ok, _ = register_user(conn, "ANNA", "LongEnough1")
    assert ok is False


def test_password_is_not_stored_as_plain_text(tmp_path):
    conn = make_db(tmp_path)
    register_user(conn, "anna", "LongEnough1")
    user_row = get_user(conn, "anna")
    assert "LongEnough1" not in user_row[2]


# ---- incidents & OOP model ---------------------------------------------------

def test_incident_risk_score_and_escalation():
    incident = make_sample_incident()
    assert incident.is_high_risk() is True
    assert incident.risk_score() >= 65

    incident.escalate(analyst="awa")
    assert incident.status == "ESCALATED"
    assert incident.escalated_by == "awa"


def test_create_read_update_delete_incident(tmp_path):
    conn = make_db(tmp_path)
    incident = make_sample_incident()

    # Create
    new_id = create_incident(conn, incident)
    assert new_id is not None

    # Read + DataFrame conversion
    incidents = get_all_incidents(conn)
    assert len(incidents) == 1
    df = incidents_to_dataframe(incidents)
    assert "cve_id" in df.columns
    assert df.iloc[0]["cve_id"] == "CVE-2026-0001"

    # Update status with analyst audit trail
    updated = update_incident_status(conn, "CVE-2026-0001", "ESCALATED", analyst="awa")
    assert updated == 1
    refreshed = get_all_incidents(conn)[0]
    assert refreshed.status == "ESCALATED"
    assert refreshed.escalated_by == "awa"

    # Delete
    removed = delete_incident(conn, "CVE-2026-0001")
    assert removed == 1
    assert len(get_all_incidents(conn)) == 0


# ---- AI (no network: a fake client stands in) -----------------------------------

class FakeClient:
    """Pretends to be the AI client and records the messages it received."""

    def __init__(self):
        self.sent = None
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.sent = kwargs["messages"]
        message = type("Message", (), {"content": "fake answer"})()
        choice = type("Choice", (), {"message": message})()
        return type("Response", (), {"choices": [choice]})()


def test_summary_mentions_rows_and_columns():
    text = build_data_summary(pd.DataFrame({"x": [1, 2, 3]}))
    assert "3 rows" in text and "x" in text


def test_summary_counts_the_categories():
    text = build_data_summary(pd.DataFrame({"kind": ["cat", "cat", "dog"]}))
    assert "cat: 2" in text and "dog: 1" in text


def test_ask_ai_sends_the_question_and_returns_the_answer():
    client = FakeClient()
    answer = ask_ai("How many rows?", pd.DataFrame({"x": [1, 2]}), client=client)
    assert answer == "fake answer"
    assert client.sent[-1] == {"role": "user", "content": "How many rows?"}


def test_ask_ai_without_a_key_does_not_crash():
    result = ask_ai("hi", pd.DataFrame({"x": [1]}))
    assert "No API key" in result
