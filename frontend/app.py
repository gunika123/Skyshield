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
SEVERITY_COLORS = {
    "Low": "#38bdf8",
    "Medium": "#eab308",
    "High": "#f97316",
    "Critical": "#ef4444",
}


st.set_page_config(page_title="SkyShield", layout="wide")

st.markdown(
    """
    <style>
    [data-testid="stAppViewContainer"] {
        background: #120e24;
    }
    [data-testid="stHeader"] {
        background: #120e24;
    }
    [data-testid="stSidebar"] {
        background: #17132e;
        border-right: 1px solid #2b2549;
        min-width: 205px;
    }
    [data-testid="stSidebar"] > div:first-child {
        padding-top: 1.25rem;
    }
    [data-testid="stSidebarNav"] {
        display: none;
    }
    .brand {
        color: #f1edff;
        font-size: 20px;
        font-weight: 800;
        line-height: 1.1;
        margin-bottom: 2px;
    }
    .brand-subtitle {
        color: #c7c0dd;
        font-size: 12px;
        line-height: 1.35;
        margin-bottom: 18px;
    }
    [data-testid="stMetric"] {
        background: #201a3a;
        border: 1px solid #4b3d78;
        border-radius: 10px;
        padding: 13px 16px 12px 16px;
    }
    [data-testid="stMetricLabel"] {
        color: #ddd7ef;
    }
    [data-testid="stMetricValue"] {
        color: #a78bfa;
        font-weight: 800;
    }
    .metric-red [data-testid="stMetricValue"] {
        color: #ef4444;
    }
    .metric-yellow [data-testid="stMetricValue"] {
        color: #eab308;
    }
    .result-card {
        background: #201a3a;
        border: 1px solid #ef4444;
        border-left: 4px solid #ef4444;
        border-radius: 10px;
        padding: 16px 18px 14px 18px;
        margin: 6px 0 16px 0;
    }
    .result-card.normal {
        border: 1px solid #38bdf8;
        border-left: 4px solid #38bdf8;
    }
    .severity-pill {
        display: inline-block;
        background: #ef4444;
        color: #120e24;
        border-radius: 7px;
        padding: 4px 9px;
        font-size: 12px;
        font-weight: 900;
        margin-bottom: 8px;
    }
    .result-title {
        color: #f1edff;
        font-size: 19px;
        font-weight: 800;
        margin: 3px 0 7px 0;
    }
    .result-detail, .result-detail li {
        color: #ddd7ef;
        font-size: 13px;
    }
    .controls-card {
        background: #201a3a;
        border-radius: 10px;
        padding: 14px 16px 12px 16px;
    }
    .stButton > button {
        border-radius: 7px;
        border: 1px solid #8b6de8;
        background: #a78bfa;
        color: #120e24;
        font-weight: 800;
    }
    div[data-testid="stSlider"] {
        margin-top: -5px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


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


def send(event):
    return requests.post(f"{API}/analyze", json=event, timeout=10).json()


try:
    alerts = requests.get(f"{API}/alerts", timeout=10).json()
except requests.RequestException:
    alerts = []
    backend_error = True
else:
    backend_error = False

if "last_result" not in st.session_state:
    st.session_state.last_result = None

with st.sidebar:
    st.markdown(
        '<div class="brand">SkyShield</div>'
        '<div class="brand-subtitle">Aviation cyber threat<br> detection - simulated<br> data</div>',
        unsafe_allow_html=True,
    )
    page = st.radio(
        "Navigation",
        ["Live monitor", "Alerts", "Map"],
        label_visibility="collapsed",
    )

total_alerts = len(alerts)
highest_risk = max([alert["risk"] for alert in alerts], default=0)
critical_alerts = sum(severity_from_risk(alert["risk"]) == "Critical" for alert in alerts)

metric_left, metric_middle, metric_right = st.columns(3)
metric_left.metric("Total alerts", total_alerts)
metric_middle.metric("Critical", critical_alerts)
metric_right.metric("Highest risk", highest_risk)

if backend_error:
    st.error("Backend is not running. Start it first (see README).")

if page == "Live monitor":
    result = st.session_state.last_result
    if result:
        from_simulation = any(result is r for r in st.session_state.get("sim_results", []))
        st.subheader("Highest-risk threat" if from_simulation else "Latest event")
        severity = result.get("severity") or severity_from_risk(result["risk"])
        is_normal = result["threat"].lower() in ("normal", "none") or not result["actions"]
        if is_normal:
            card_class = "result-card normal"
            pill_color = "#38bdf8"
            pill_text = "NORMAL"
        else:
            card_class = "result-card"
            pill_color = SEVERITY_COLORS.get(severity, "#ef4444")
            pill_text = severity.upper()

        title = (
            f"Normal event - risk {result['risk']}/100"
            if is_normal
            else f"{nice(result['threat'])} - risk {result['risk']}/100"
        )
        details = ""
        if not is_normal:
            if result.get("reason"):
                details += f"<div class='result-detail'>{result['reason']}</div>"
            if result["actions"]:
                details += "<div class='result-detail'><strong>What to do:</strong><ol>"
                details += "".join(f"<li>{action}</li>" for action in result["actions"])
                details += "</ol></div>"
        else:
            details = "<div class='result-detail'>No threat action is required.</div>"

        st.markdown(
            f"<div class='{card_class}'>"
            f"<span class='severity-pill' style='background:{pill_color}'>{pill_text}</span>"
            f"<div class='result-title'>{title}</div>{details}</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            "<div class='result-card normal'>"
            "<span class='severity-pill' style='background:#38bdf8'>READY</span>"
            "<div class='result-title'>Send an event to analyze</div>"
            "<div class='result-detail'>The latest real result will appear here.</div>"
            "</div>",
            unsafe_allow_html=True,
        )

    st.markdown("<div class='controls-card'>", unsafe_allow_html=True)
    st.markdown("**Send event**")
    choice = st.selectbox("Simulate an event", list(SAMPLES), label_visibility="collapsed")
    sample = SAMPLES[choice]
    asset = st.selectbox(
        "Asset", list(ASSETS), index=1 if "asset" in sample else 0
    )

    event = {}
    for name, (label, biggest) in SLIDERS.items():
        value = st.slider(label, 0, biggest, sample.get(name, 0), key=f"{name}_{choice}")
        if value > 0:
            event[name] = value
    if ASSETS[asset]:
        event["asset"] = ASSETS[asset]

    if st.button("Analyze event", use_container_width=True):
        try:
            st.session_state.last_result = send(event)
            st.rerun()
        except requests.RequestException:
            st.error("Could not analyze the event.")

    if st.button("Start simulation", use_container_width=True):
        st.session_state.sim_results = []
        for _ in range(10):
            try:
                result = send(random_event())
                st.session_state.sim_results.append(result)
                time.sleep(0.35)
            except requests.RequestException:
                st.error("Could not complete the simulation.")
                break
        st.rerun()
    st.markdown("</div>", unsafe_allow_html=True)

elif page == "Alerts":
    st.subheader("All alerts, highest risk first")
    if alerts:
        table = pd.DataFrame(alerts).sort_values("risk", ascending=False)
        table["asset"] = table["asset"].apply(nice)
        table["threat"] = table["threat"].apply(nice)
        table["severity"] = table["risk"].apply(severity_from_risk)
        display_table = table[["id", "asset", "threat", "risk", "severity", "status"]].copy()
        display_table.columns = ["ID", "Asset", "Threat", "Risk", "Severity", "Status"]
        display_table["ID"] = display_table["ID"].str[:4]
        display_table["_full_id"] = table["id"]

        st.subheader("Alerts by threat")
        st.bar_chart(display_table["Threat"].value_counts())
        st.subheader("All alerts, highest risk first")
        st.dataframe(display_table, hide_index=True)

        st.subheader("Change alert status")
        names = display_table["Threat"] + " - " + display_table["Asset"] + " (" + display_table["ID"] + ")"
        labels = dict(zip(display_table["ID"], names))
        short_id = st.selectbox("Alert", display_table["ID"], format_func=labels.get)
        full_id = display_table.loc[display_table["ID"] == short_id, "_full_id"].iloc[0]
        status = st.selectbox("New status", ["New", "Investigating", "Resolved"])
        if st.button("Update status"):
            try:
                reply = requests.post(
                    f"{API}/alerts/{full_id}/status", json={"status": status}, timeout=10
                )
                if reply.ok:
                    st.rerun()
                else:
                    st.error("Could not update the status.")
            except requests.RequestException:
                st.error("Could not update the status.")
    else:
        st.write("No alerts yet. Send an attack event.")

elif page == "Map":
    st.subheader("Aircraft position check (simulated)")
    km = st.slider("Distance from expected path (km)", 0, 50, 12)

    lat, lon = 30.67, 76.79
    reported_lon = lon + km / 95.5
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

if page == "Live monitor" and "sim_results" in st.session_state:
    st.subheader("Last simulation")
    top = max(st.session_state.sim_results, key=lambda r: r["risk"], default=None)
    if top and top["actions"]:
        st.error(f"Highest risk: {nice(top['threat'])} - risk {top['risk']}/100")
    rows = []
    for number, r in enumerate(st.session_state.sim_results, start=1):
        normal = r["threat"].lower() in ("normal", "none") or not r["actions"]
        rows.append({
            "Event": number,
            "Threat": "Normal" if normal else nice(r["threat"]),
            "Severity": "-" if normal else r.get("severity") or severity_from_risk(r["risk"]),
            "Risk": r["risk"],
        })
    st.dataframe(pd.DataFrame(rows), hide_index=True)