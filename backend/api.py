"""REST API. Run from the project folder: uvicorn backend.api:app --reload"""
from typing import Literal
from uuid import uuid4

import pandas as pd
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from .model import FEATURES, make_data, train, predict, normal_values, reason_for_event

# importance of each asset, 1 to 5
ASSETS = {"passenger_wifi": 2, "checkin_kiosk": 3, "baggage_system": 4,
          "booking_server": 4, "atc_feed": 5, "aircraft_gateway": 5}

PLAYBOOKS = {
    "normal": [],
    "brute_force": ["Lock the account", "Block the source", "Turn on multi-factor login"],
    "port_scan": ["Block the scanning host", "Close unused ports"],
    "dos": ["Rate-limit traffic", "Switch to the backup service"],
    "data_theft": ["Isolate the host", "Revoke credentials", "Preserve logs"],
    "position_spoofing": ["Cross-check with radar", "Mark track untrusted", "Notify ATC"],
    "unknown_anomaly": ["Assign to an analyst", "Capture traffic"],
}

app = FastAPI(title="SkyShield API")
training_data = make_data()
normal_baseline = normal_values(training_data)
anomaly, classifier = train(training_data)
history = []  # kept in memory, cleared on restart


def severity_for_risk(risk):
    if risk <= 24:
        return "Low"
    if risk <= 49:
        return "Medium"
    if risk <= 74:
        return "High"
    return "Critical"


class Event(BaseModel):
    asset: str = "booking_server"
    failed_logins: float = Field(1, ge=0)
    ports_touched: float = Field(3, ge=0)
    requests_per_min: float = Field(60, ge=0)
    mb_sent_out: float = Field(6, ge=0)
    position_error_km: float = Field(0.1, ge=0)


class AlertStatusUpdate(BaseModel):
    status: Literal["New", "Investigating", "Resolved"]


@app.post("/analyze")
def analyze(event: Event):
    data = event.model_dump()
    row = pd.DataFrame([data])
    threat = str(predict(anomaly, classifier, row)[0])
    confidence = float(classifier.predict_proba(row[FEATURES]).max())
    if threat == "unknown_anomaly":
        confidence = 0.5
    risk = 0 if threat == "normal" else round(ASSETS.get(event.asset, 3) * 20 * confidence)
    reason = "" if threat == "normal" else reason_for_event(data, normal_baseline)
    severity = None if threat == "normal" else severity_for_risk(risk)
    result = {
        **data,
        "threat": threat,
        "risk": risk,
        "reason": reason,
        "severity": severity,
        "actions": PLAYBOOKS[threat],
    }
    if threat != "normal":
        result["id"] = str(uuid4())
        result["status"] = "New"
    history.append(result)
    return result


@app.get("/alerts")
def alerts():
    return sorted((h for h in history if h["threat"] != "normal"),
                  key=lambda h: h["risk"], reverse=True)


@app.post("/alerts/{alert_id}/status")
def update_alert_status(alert_id: str, update: AlertStatusUpdate):
    for alert in history:
        if alert.get("id") == alert_id:
            alert["status"] = update.status
            return alert
    raise HTTPException(status_code=404, detail="Alert not found")
