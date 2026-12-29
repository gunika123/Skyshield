import sys
import time
from pathlib import Path

import pandas as pd
import pydeck as pdk
import requests
import streamlit as st

sys.path.append(str(Path(__file__).resolve().parent.parent))
from backend.simulator import random_event

API = "http://127.0.0.1:8000"
SAMPLES = {
    "Normal traffic": {},
    "Brute force": {"failed_logins": 40},
    "Port scan": {"ports_touched": 200},
    "Denial of service": {"requests_per_min": 2000},
    "Data theft": {"mb_sent_out": 500},
    "Position spoofing": {"position_error_km": 12, "asset": "atc_feed"},
}
SLIDERS = {
    "failed_logins": ("Failed logins", 100),
    "ports_touched": ("Ports touched", 500),
    "requests_per_min": ("Requests per minute", 5000),
    "mb_sent_out": ("Data sent out (MB)", 1000),
    "position_error_km": ("Position error (km)", 50),
}
ASSETS = {"Default": None, "Air traffic control feed": "atc_feed"}
STYLES = {
    "Low": (st.info, "🔵"),
    "Medium": (st.warning, "🟡"),
    "High": (st.error, "🟠"),
    "Critical": (st.error, "🔴"),
}


def nice(text):
    names = {"dos": "Denial of service", "atc_feed": "Air traffic control feed"}
    text = str(text)
    return names.get(text.lower(), text.replace("_", " ").capitalize())


def severity_from_risk(risk):
    if risk >= 75:
        return "Critical"
    if risk >= 50:
        return "High"
    if risk >= 25:
        return "Medium"
    return "Low"


def show_result(r):
    if r["threat"].lower() in ("normal", "none") or not r["actions"]:
        st.success(f"✅ Normal event (risk {r['risk']}/100)")
        return
    severity = r.get("severity") or severity_from_risk(r["risk"])
    box, icon = STYLES[severity]
    box(f"{icon} **{severity}: {nice(r['threat'])}** (risk {r['risk']}/100)")
    if r.get("reason"):
        st.write(f"**Why:** {r['reason']}")
    st.write("**What to do:**")
    for action in r["actions"]:
        st.write(f"- {action}")


def send(event):
    return requests.post(f"{API}/analyze", json=event, timeout=10).json()


st.set_page_config(page_title="SkyShield", layout="wide")
st.title("SkyShield: aviation threat monitor")

cards = st.container()
send_tab, alerts_tab, map_tab = st.tabs(["Send event", "Alerts", "Map"])

try:
    with send_tab:
        if st.button("Start simulation"):
            for number in range(1, 11):
                st.write(f"**Event {number}**")
                show_result(send(random_event()))
                time.sleep(1)

        choice = st.selectbox("Simulate an event", list(SAMPLES))
        sample = SAMPLES[choice]
        asset = st.selectbox(
            "Asset", list(ASSETS), index=1 if "asset" in sample else 0, key=f"asset_{choice}"
        )

        st.caption("Leave a slider at 0 to use the normal value.")
        event = {}
        for name, (label, biggest) in SLIDERS.items():
            value = st.slider(label, 0, biggest, sample.get(name, 0), key=f"{name}_{choice}")
            if value > 0:
                event[name] = value
        if ASSETS[asset]:
            event["asset"] = ASSETS[asset]

        if st.button("Send event"):
            show_result(send(event))

    alerts = requests.get(f"{API}/alerts", timeout=10).json()

    with cards:
        left, right = st.columns(2)
        left.metric("Total alerts", len(alerts))
        right.metric("Highest risk", max([a["risk"] for a in alerts], default=0))

    with alerts_tab:
        if alerts:
            table = pd.DataFrame(alerts).sort_values("risk", ascending=False)
            table["asset"] = table["asset"].apply(nice)
            table["threat"] = table["threat"].apply(nice)
            table["severity"] = table["risk"].apply(severity_from_risk)
            table = table[["id", "asset", "threat", "risk", "severity", "status"]]
            table.columns = ["ID", "Asset", "Threat", "Risk", "Severity", "Status"]

            st.subheader("Alerts by threat")
            st.bar_chart(table["Threat"].value_counts())
            st.subheader("All alerts, highest risk first")
            st.dataframe(table.assign(ID=table["ID"].str[:4]), hide_index=True)

            st.subheader("Change alert status")
            names = table["Threat"] + " - " + table["Asset"] + " (" + table["ID"].str[:4] + ")"
            labels = dict(zip(table["ID"], names))
            alert_id = st.selectbox("Alert", table["ID"], format_func=labels.get)      
            status = st.selectbox("New status", ["New", "Investigating", "Resolved"])
            if st.button("Update status"):
                reply = requests.post(
                    f"{API}/alerts/{alert_id}/status", json={"status": status}, timeout=10
                )
                if reply.ok:
                    st.rerun()
                else:
                    st.error("Could not update the status.")
        else:
            st.write("No alerts yet. Send an attack event.")
except requests.ConnectionError:
    st.error("Backend is not running. Start it first (see README).")

with map_tab:
    st.subheader("Aircraft position check (simulated)")
    km = st.slider("Distance from expected path (km)", 0, 50, 12)

    lat, lon = 30.67, 76.79  # sample point over Punjab
    reported_lon = lon + km / 95.5  # about 95.5 km in one degree here
    positions = pd.DataFrame({
        "lat": [lat, lat],
        "lon": [lon, reported_lon],
        "color": [[56, 189, 248], [239, 68, 68]],
    })
    connection = pd.DataFrame({
        "from_lon": [lon],
        "from_lat": [lat],
        "to_lon": [reported_lon],
        "to_lat": [lat],
    })
    map_deck = pdk.Deck(
        map_style="light",
        initial_view_state=pdk.ViewState(latitude=lat, longitude=lon, zoom=9),
        layers=[
            pdk.Layer(
                "LineLayer",
                connection,
                get_source_position="[from_lon, from_lat]",
                get_target_position="[to_lon, to_lat]",
                get_color=[100, 116, 139],
                get_width=4,
            ),
            pdk.Layer(
                "ScatterplotLayer",
                positions,
                get_position="[lon, lat]",
                get_fill_color="color",
                get_radius=1200,
                radius_min_pixels=12,
                radius_max_pixels=24,
            ),
        ],
    )
    st.pydeck_chart(map_deck)
    st.write("🔵 Expected position  |  🔴 Reported position")

    if km >= 5:
        st.error(f"🔴 Possible spoofing: the aircraft appears {km} km off its expected path.")
        st.write("**What to do:** check the position with radar and tell air traffic control.")
    else:
        st.success("✅ Position is close to the expected path.")