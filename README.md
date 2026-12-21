# Security Incident Console

My appliication helps security analysts and non-technical colleagues monitor, score, filter, and escalate security incidents and known vulnerabilities from a single workspace.It built for security analysts and non-technical colleagues who need a simple dashboard to triage vulnerabilities, log escalations, and summarize incident risk.


**Data:** The Data come from CISA Known Exploited Vulnerabilities (KEV) Catalog. url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

## Run it

```
python -m pip install -r requirements.txt
python fetch_data.py        # get the data from the API
python load_data.py         # put it in the database
streamlit run main.py       # start the app
```

To use the Ask AI page, copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml` and put your key in it (never upload that file).

## What is in it

| File | Job |
|---|---|
| `fetch_data.py` | gets the data from the API |
| `load_data.py` | copies it into the database |
| `main.py`, `pages/` | the Streamlit app |
| `app_model/` | the code: database, schema, users, SecurityIncident records, login state, AI |
