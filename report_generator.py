
import pandas as pd

def alerts_to_csv(alerts):
    """Return alert data as downloadable CSV bytes."""

    columns = [
        "rule",
        "severity",
        "description",
        "source_ip",
        "username",
        "event_count",
        "first_seen",
        "last_seen",
        "status",
    ]

    if alerts.empty:
        return pd.DataFrame(columns=columns).to_csv(index=False).encode(
            "utf-8"
        )

    return alerts[columns].to_csv(index=False).encode("utf-8")