import pandas as pd
import requests
import streamlit as st

API = "http://127.0.0.1:8000"
SAMPLES = {
    "Normal traffic": {},
    "Brute force": {"failed_logins": 40},
    "Port scan": {"ports_touched": 200},
    "Denial of service": {"requests_per_min": 2000},
    "Data theft": {"mb_sent_out": 500},
    "Position spoofing": {"position_error_km": 12, "asset": "atc_feed"},
}

st.set_page_config(page_title="SkyShield", layout="wide")
st.title("SkyShield: aviation threat monitor")
choice = st.selectbox("Simulate an event", list(SAMPLES))
try:
    if st.button("Send event"):
        r = requests.post(f"{API}/analyze", json=SAMPLES[choice], timeout=10).json()
        st.subheader(f"{r['threat']} (risk {r['risk']}/100)")
        for action in r["actions"]:
            st.write(f"- {action}")
    alerts = requests.get(f"{API}/alerts", timeout=10).json()
    st.subheader("Alert queue")
    if alerts:
        st.dataframe(pd.DataFrame(alerts)[["asset", "threat", "risk"]], hide_index=True)
    else:
        st.write("No alerts yet. Send an attack event.")
except requests.ConnectionError:
    st.error("Backend is not running. Start it first (see README).")
