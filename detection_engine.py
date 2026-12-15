import hashlib
import json

import pandas as pd

def make_alert(
    rule,
    severity,
    description,
    events,
):
    """Create a stable alert record from matching events."""

    events = events.sort_values("timestamp")

    first_seen = events["timestamp"].min()
    last_seen = events["timestamp"].max()

    ip = str(events["source_ip"].iloc[0])
    username = str(events["username"].iloc[0])

    evidence = events[
        ["timestamp", "source_ip", "username",
         "event_type", "status", "message"]
    ].copy()

    evidence["timestamp"] = evidence["timestamp"].astype(str)

    evidence_json = evidence.to_json(orient="records")

    # Stable key prevents duplicate alerts on dashboard reruns.
    raw_key = (
        f"{rule}|{ip}|{username}|"
        f"{first_seen.isoformat()}|{last_seen.isoformat()}"
    )
    alert_key = hashlib.sha256(raw_key.encode()).hexdigest()

    return {
        "alert_key": alert_key,
        "rule": rule,
        "severity": severity,
        "description": description,
        "source_ip": ip,
        "username": username,
        "event_count": len(events),
        "first_seen": first_seen.isoformat(),
        "last_seen": last_seen.isoformat(),
        "evidence_json": evidence_json,
    }

def detect_alerts(df):
    """Apply simple, explainable SIEM detection rules."""

    alerts = []

    if df.empty:
        return alerts

    df = df.copy()
    df["timestamp"] = pd.to_datetime(
        df["timestamp"], format="mixed", utc=True
    )
    df = df.sort_values("timestamp")

    failures = df[
        (df["event_type"] == "LOGIN")
        & (df["status"] == "FAILED")
    ]

    # Rule 1: 5 or more failures within a rolling 5-minute window.
    for ip, group in failures.groupby("source_ip"):
        group = group.sort_values("timestamp").reset_index(drop=True)

        for i, row in group.iterrows():
            window_start = row["timestamp"] - pd.Timedelta(minutes=5)

            window = group[
                (group["timestamp"] >= window_start)
                & (group["timestamp"] <= row["timestamp"])
            ]

            if len(window) >= 5:
                alerts.append(make_alert(
                    "BRUTE_FORCE",
                    "HIGH",
                    f"{len(window)} failed logins from {ip} "
                    "within 5 minutes",
                    window,
                ))
                break

    # Rule 2: failed logins followed by success for the same IP/user.
    for (ip, username), group in df.groupby(
        ["source_ip", "username"]
    ):
        group = group.sort_values("timestamp")

        failed = group[
            (group["event_type"] == "LOGIN")
            & (group["status"] == "FAILED")
        ]

        successful = group[
            (group["event_type"] == "LOGIN")
            & (group["status"] == "SUCCESS")
        ]

        for _, success in successful.iterrows():
            prior = failed[
                (failed["timestamp"] < success["timestamp"])
                & (
                    failed["timestamp"]
                    >= success["timestamp"] - pd.Timedelta(minutes=10)
                )
            ]

            if len(prior) >= 3:
                evidence = pd.concat(
                    [prior, successful[
                        successful["timestamp"] == success["timestamp"]
                    ]]
                )

                alerts.append(make_alert(
                    "FAILURES_THEN_SUCCESS",
                    "MEDIUM",
                    f"Successful login for {username} from {ip} "
                    "after multiple failures",
                    evidence,
                ))
                break

    # Rule 3: administrator privileged activity.
    privileged = df[
        (df["event_type"] == "PRIVILEGED_ACTION")
        & (df["username"].str.lower() == "admin")
    ]

    for _, event in privileged.iterrows():
        alerts.append(make_alert(
            "ADMIN_ACTIVITY",
            "HIGH",
            f"Administrator privileged action from "
            f"{event['source_ip']}",
            privileged[
                privileged["timestamp"] == event["timestamp"]
            ],
        ))

    # Rule 4: password spraying - one IP failing against many accounts.
    for ip, group in failures.groupby("source_ip"):
        group = group.sort_values("timestamp").reset_index(drop=True)

        for _, row in group.iterrows():
            window = group[
                (group["timestamp"] >= row["timestamp"] - pd.Timedelta(minutes=10))
                & (group["timestamp"] <= row["timestamp"])
            ]

            if window["username"].nunique() >= 4:
                alerts.append(make_alert(
                    "PASSWORD_SPRAYING",
                    "MEDIUM",
                    f"{ip} failed to log in as "
                    f"{window['username'].nunique()} different users "
                    "within 10 minutes",
                    window,
                ))
                break

    # Rule 5: privileged action from an address outside private ranges.
    def is_private(ip):
        return ip.startswith(("10.", "192.168.", "127.")) or (
            ip.startswith("172.")
            and ip.split(".")[1].isdigit()
            and 16 <= int(ip.split(".")[1]) <= 31
        )

    all_privileged = df[df["event_type"] == "PRIVILEGED_ACTION"]

    for _, event in all_privileged.iterrows():
        if event["username"].lower() != "admin" and not is_private(
            str(event["source_ip"])
        ):
            alerts.append(make_alert(
                "EXTERNAL_PRIVILEGED_ACTION",
                "HIGH",
                f"Privileged action by {event['username']} from "
                f"external address {event['source_ip']}",
                all_privileged[
                    (all_privileged["timestamp"] == event["timestamp"])
                    & (all_privileged["username"] == event["username"])
                ],
            ))

    # Avoid duplicate alerts from multiple matching windows.
    unique_alerts = {}
    for alert in alerts:
        unique_alerts[alert["alert_key"]] = alert

    return list(unique_alerts.values())