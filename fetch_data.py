from pathlib import Path
import pandas as pd
import requests

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PARAMS = {}                     # No query parameters are needed because CISA publishes a single JSON catalog file
RECORDS_KEY = "vulnerabilities"

RENAME = {
    "cveID": "cve_id",
    "vendorProject": "vendor",
    "product": "product",
    "vulnerabilityName": "incident_name",
    "dateAdded": "date_added",
    "dueDate": "due_date",
    "knownRansomwareCampaignUse": "ransomware_use",
    "requiredAction": "action",
}

KEEP = [
    "cve_id",
    "vendor",
    "product",
    "incident_name",
    "date_added",
    "due_date",
    "ransomware_use",
    "action",
]

MUST_HAVE = ["cve_id", "incident_name"]

RAW_FILE = Path(__file__).parent / "DATA" / "raw.csv"


def get_data(url, params):      #Fetch JSON data from the API and return it as a Python dictionary (or None on error).
    try:
        response = requests.get(url, params=params, timeout=15)
        response.raise_for_status()
        return response.json()
    except requests.RequestException as error:
        print("Could not get the data:", error)
        return None


def make_table(data, records_key):   #Extract the records list from the JSON payload and convert it into a DataFrame.
    records = data[records_key] if records_key else data
    return pd.json_normalize(records, sep="_")


def tidy_data(df):                   #Rename columns, keep only relevant fields, and remove incomplete rows.
    tidy = df.rename(columns=RENAME)
    available_cols = [col for col in KEEP if col in tidy.columns]
    tidy = tidy[available_cols].copy()
    tidy = tidy.dropna(subset=MUST_HAVE)
    print(tidy.shape)
    return tidy


def save_data(df, path):             #Create the output folder if needed and save the cleaned DataFrame as CSV.
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    print(f"Saved {len(df)} rows to {path}")


if __name__ == "__main__":
    data = get_data(URL, PARAMS)
    if data is not None:
        table = make_table(data, RECORDS_KEY)
        table = tidy_data(table)
