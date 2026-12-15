
import pandas as pd

REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "status",
    "message",
]

def normalize_logs(df):
    """Validate and normalize a CSV security log DataFrame."""

    # Allow common alternative column names.
    aliases = {
        "ip": "source_ip",
        "src_ip": "source_ip",
        "user": "username",
        "event": "event_type",
        "result": "status",
        "time": "timestamp",
        "datetime": "timestamp",
        "description": "message",
    }

    df = df.copy()
    df.columns = [
        aliases.get(str(column).strip().lower(),
                    str(column).strip().lower())
        for column in df.columns
    ]

    # Provide optional fields when absent.
    for column in REQUIRED_COLUMNS:
        if column not in df.columns:
            if column in ["message", "username"]:
                df[column] = ""
            else:
                raise ValueError(
                    f"Missing required CSV column: {column}"
                )

    df["timestamp"] = pd.to_datetime(
        df["timestamp"], format="mixed", errors="coerce", utc=True
    )

    df["source_ip"] = (
        df["source_ip"].fillna("unknown").astype(str).str.strip()
    )
    df["username"] = (
        df["username"].fillna("unknown").astype(str).str.strip()
    )
    df["event_type"] = (
        df["event_type"].fillna("UNKNOWN").astype(str).str.upper()
    )
    df["status"] = (
        df["status"].fillna("UNKNOWN").astype(str).str.upper()
    )
    df["message"] = df["message"].fillna("").astype(str)

    df = df.dropna(subset=["timestamp"])

    # Remove blank IP/user values.
    df.loc[df["source_ip"] == "", "source_ip"] = "unknown"
    df.loc[df["username"] == "", "username"] = "unknown"

    return df[REQUIRED_COLUMNS].sort_values("timestamp").reset_index(
        drop=True
    )