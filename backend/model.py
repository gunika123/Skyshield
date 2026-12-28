"""Basic aviation cyber threat detector (simulated data)."""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

FEATURES = ["failed_logins", "ports_touched", "requests_per_min", "mb_sent_out", "position_error_km"]

FEATURE_NAMES = {
    "failed_logins": "Failed logins",
    "ports_touched": "Ports touched",
    "requests_per_min": "Requests per minute",
    "mb_sent_out": "MB sent",
    "position_error_km": "Position error km",
}

# attack name -> (feature it raises, low, high)
ATTACKS = {
    "brute_force": ("failed_logins", 8, 80),
    "port_scan": ("ports_touched", 15, 400),
    "dos": ("requests_per_min", 150, 3000),
    "data_theft": ("mb_sent_out", 30, 900),
    "position_spoofing": ("position_error_km", 1, 40),
}


def make_data(n=5000, seed=1):
    rng = np.random.default_rng(seed)
    df = pd.DataFrame({
        "failed_logins": rng.poisson(1, n),
        "ports_touched": 1 + rng.poisson(2, n),
        "requests_per_min": rng.normal(60, 20, n).clip(1),
        "mb_sent_out": rng.gamma(2, 3, n),
        "position_error_km": np.abs(rng.normal(0, 0.15, n)),
    }).astype(float)
    df["label"] = rng.choice(["normal", *ATTACKS], n, p=[0.8, 0.04, 0.04, 0.04, 0.04, 0.04])
    for name, (feature, low, high) in ATTACKS.items():
        rows = df.label == name
        df.loc[rows, feature] = rng.uniform(low, high, rows.sum())

    # real attacks can also raise other values a little
    extra = np.random.default_rng(seed + 1)
    for name, (feature, _, _) in ATTACKS.items():
        for other, low, high in ATTACKS.values():
            if other == feature:
                continue
            rows = (df.label == name) & (extra.random(len(df)) < 0.3)
            df.loc[rows, other] = extra.uniform(low, low + (high - low) * 0.15, rows.sum())
    return df


def train(df):
    anomaly = IsolationForest(contamination=0.01, random_state=0)
    anomaly.fit(df[df.label == "normal"][FEATURES])
    classifier = RandomForestClassifier(random_state=0).fit(df[FEATURES], df.label)
    return anomaly, classifier


def predict(anomaly, classifier, events):
    labels = classifier.predict(events[FEATURES])
    odd = anomaly.predict(events[FEATURES]) == -1
    return np.where((labels == "normal") & odd, "unknown_anomaly", labels)


def normal_values(df):
    normal_rows = df[df["label"] == "normal"]
    return normal_rows[FEATURES].mean().to_dict()


def reason_for_event(event, baseline):
    differences = {
        feature: (float(event[feature]) - normal) / normal
        for feature, normal in baseline.items()
    }
    feature = max(differences, key=differences.get)
    if differences[feature] <= 0:
        return ""
    decimals = 1 if feature == "position_error_km" else 0
    return f"{FEATURE_NAMES[feature]}: {event[feature]:g} (normal is about {baseline[feature]:.{decimals}f})"


if __name__ == "__main__":
    train_df, test_df = train_test_split(make_data(), test_size=0.3, random_state=0)
    anomaly, classifier = train(train_df)
    print(classification_report(test_df.label, predict(anomaly, classifier, test_df),
                                zero_division=0))