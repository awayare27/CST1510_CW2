import streamlit as st

# Protect the page so unauthenticated users cannot access the AI assistant
from app_model.session import require_login
from app_model.db import connect_database
from app_model.schema import create_all_tables
from app_model.records import get_all_incidents, incidents_to_dataframe
from app_model.ai import AI_PROVIDER, AI_SETTINGS, ask_ai, build_data_summary

# Page setup and login guard
st.set_page_config(page_title="Ask AI", layout="wide")
require_login()

st.title("Ask AI — Incident Triage Assistant")
st.write(
    "Ask questions about your SQLite security incidents. Answers are grounded in a "
    "compact summary of your current dataset."
)

# Load incidents from SQLite so the AI has up-to-date context
conn = connect_database()
create_all_tables(conn)
try:
    incidents = get_all_incidents(conn, limit=200)
finally:
    conn.close()

df = incidents_to_dataframe(incidents)


def get_api_key():
    """Safely read AI_API_KEY from Streamlit secrets without crashing if missing."""
    try:
        return st.secrets.get("AI_API_KEY", "")
    except Exception:
        # Streamlit raises StreamlitSecretNotFoundError when secrets.toml does not exist
        return ""


def build_local_fallback(dataframe, question):
    """Provide a quick local summary when AI_API_KEY is not configured yet."""
    if dataframe.empty:
        return "No incidents are currently stored in DATA/app.db."

    total = len(dataframe)
    escalated = int((dataframe["status"].str.upper() == "ESCALATED").sum())
    ransomware = int((dataframe["ransomware_use"].str.lower() == "known").sum())
    high_risk = dataframe[dataframe["risk_score"] >= 65]

    lines = [
        f"No API key configured — showing local summary for: '{question}'",
        f"- Total incidents: {total}",
        f"- Escalated: {escalated} | Known ransomware: {ransomware} | High risk (65+): {len(high_risk)}",
    ]
    if not high_risk.empty:
        top = high_risk[["cve_id", "vendor", "risk_score"]].head(5)
        lines.append("- Top high-risk CVEs:")
        for _, row in top.iterrows():
            lines.append(f"  * {row['cve_id']} ({row['vendor']}) — score {row['risk_score']}")
    return "\n".join(lines)


# Show current provider/model info and a quick expander for the dataset summary
provider_info = AI_SETTINGS.get(AI_PROVIDER, {})
st.caption(f"Provider: `{AI_PROVIDER}` | Model: `{provider_info.get('model', 'configured')}`")

with st.expander("Preview dataset summary sent to AI"):
    st.text(build_data_summary(df))

# Initialize chat history and clear button
if "messages" not in st.session_state:
    st.session_state.messages = []

if st.button("Clear chat"):
    st.session_state.messages = []
    st.rerun()

# Render previous messages
for msg in st.session_state.messages:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])

# Handle new analyst question
prompt = st.chat_input("Ask about escalated CVEs, ransomware risks, or triage steps...")
if prompt:
    # Prior conversation turns (before appending the new user prompt)
    prior_history = list(st.session_state.messages)

    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)

    api_key = get_api_key()
    if not api_key:
        reply = build_local_fallback(df, prompt)
    else:
        reply = ask_ai(
            question=prompt,
            df=df,
            api_key=api_key,
            history=prior_history,
        )

    st.session_state.messages.append({"role": "assistant", "content": reply})
    with st.chat_message("assistant"):
        st.markdown(reply)
