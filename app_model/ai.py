from openai import OpenAI, OpenAIError

# ---- Settings ------------------------------------------------------------------
# Supports Groq (free tier / OpenAI-compatible) or OpenAI
AI_PROVIDER = "groq"  # "groq" or "openai"
AI_SETTINGS = {
    "groq": {"base_url": "https://api.groq.com/openai/v1", "model": "llama-3.3-70b-versatile"},
    "openai": {"base_url": None, "model": "gpt-4o-mini"},
}
# Model names change over time. If you get a "model not found" error, look at the
# provider's current model list and paste a current name into "model" above.

SYSTEM_PROMPT = (
    "You are a careful cybersecurity triage assistant inside the Security Incident Console. "
    "You are given a summary of the app's incident dataset (CISA KEV and analyst-reported records). "
    "Answer using only that summary, explain terms clearly for non-technical colleagues, "
    "and if the summary does not contain the answer, say so instead of guessing. Keep answers short."
)


def build_data_summary(df, sample_rows=5):
    """Turn a DataFrame into a short text summary for the AI model.

    Sending a summary (not the entire table) is faster, cheaper, and avoids
    exposing unnecessary records in the prompt.
    """
    if df is None or df.empty:
        return "The incident dataset is currently empty (0 rows)."

    lines = [f"The incident dataset has {len(df)} rows and these columns: {', '.join(df.columns)}."]

    # Summarize numeric columns like alert_threshold and risk_score
    numbers = df.select_dtypes("number").drop(columns=["row_id", "id"], errors="ignore")
    if not numbers.empty:
        lines.append("Numeric columns (count, mean, min, max):")
        lines.append(numbers.describe().loc[["count", "mean", "min", "max"]].round(2).to_string())

    # Summarize low-cardinality categories like status or ransomware_use
    for column in df.select_dtypes(exclude="number").columns:
        if 1 < df[column].nunique() <= 20:
            counts = df[column].value_counts().head(10)
            lines.append(f"Rows per {column}: " + ", ".join(f"{k}: {v}" for k, v in counts.items()))

    # Include a small sample of rows so the model can cite real CVE/incident IDs
    lines.append(f"First {min(sample_rows, len(df))} rows:")
    lines.append(df.head(sample_rows).to_string(index=False))
    return "\n".join(lines)


def make_client(api_key):
    """Create the OpenAI-compatible client for the selected provider."""
    settings = AI_SETTINGS[AI_PROVIDER]
    return OpenAI(api_key=api_key, base_url=settings["base_url"])


def ask_ai(question, df, api_key=None, history=None, client=None):
    """Ask one question about the security incidents. Returns the answer as text.

    history: list of earlier {"role": ..., "content": ...} dicts.
    client:  optional client (useful for unit tests without network calls).
    """
    if client is None:
        if not api_key:
            return "No API key found. Add AI_API_KEY to .streamlit/secrets.toml (or Streamlit Cloud secrets)."
        client = make_client(api_key)

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "system", "content": build_data_summary(df)},
    ]
    # Keep only prior user/assistant turns so history stays clean
    if history:
        messages.extend(history)
    messages.append({"role": "user", "content": question})

    try:
        response = client.chat.completions.create(
            model=AI_SETTINGS[AI_PROVIDER]["model"],
            messages=messages,
            temperature=0.2,
        )
    except OpenAIError as error:
        return f"The AI service returned an error: {error}"

    return response.choices[0].message.content
