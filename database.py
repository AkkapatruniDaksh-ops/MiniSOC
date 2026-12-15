"""SQLite database layer for Mini SOC.

One database file (minisoc.db) holds everything:

    users             accounts created through the Register page
    ingestion_batches history of CSV imports
    events            normalized security events
    alerts            detections, with incident status and assignee
    incident_notes    analyst notes attached to an alert
    blocked_ips       IPs blocked as a response action
    audit_log         who did what, and when

Run `python database.py` to create the database and print a summary.
"""

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

DB_PATH = str(Path(__file__).resolve().parent / "minisoc.db")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def get_connection():
    """Open the database; commit on success, roll back on error, always close."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name       TEXT,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'analyst'
                    CHECK (role IN ('admin', 'analyst', 'viewer')),
    is_active       INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    created_at      TEXT NOT NULL,
    last_login      TEXT
);

CREATE TABLE IF NOT EXISTS ingestion_batches (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    source_name    TEXT NOT NULL,
    uploaded_by    TEXT,
    row_count      INTEGER NOT NULL DEFAULT 0,
    new_rows       INTEGER NOT NULL DEFAULT 0,
    duplicate_rows INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    event_id   TEXT PRIMARY KEY,
    timestamp  TEXT NOT NULL,
    source_ip  TEXT,
    username   TEXT,
    event_type TEXT,
    status     TEXT,
    message    TEXT,
    batch_id   INTEGER REFERENCES ingestion_batches(id)
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_key     TEXT PRIMARY KEY,
    rule          TEXT,
    severity      TEXT,
    description   TEXT,
    source_ip     TEXT,
    username      TEXT,
    event_count   INTEGER,
    first_seen    TEXT,
    last_seen     TEXT,
    evidence_json TEXT,
    status        TEXT DEFAULT 'Open',
    assigned_to   TEXT,
    updated_at    TEXT,
    updated_by    TEXT
);

CREATE TABLE IF NOT EXISTS incident_notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_key  TEXT NOT NULL REFERENCES alerts(alert_key) ON DELETE CASCADE,
    author     TEXT NOT NULL,
    note       TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    ip         TEXT PRIMARY KEY,
    reason     TEXT,
    blocked_by TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    username   TEXT,
    action     TEXT NOT NULL,
    detail     TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_time   ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_ip     ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_notes_alert   ON incident_notes(alert_key);
CREATE INDEX IF NOT EXISTS idx_audit_time    ON audit_log(created_at);
"""


def _add_column_if_missing(conn, table, column, definition):
    columns = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})")]
    if column not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db():
    """Create all tables. Safe to run on an existing, older minisoc.db."""
    with get_connection() as conn:
        conn.executescript(SCHEMA)
        # Upgrade databases created by the earlier version of the project.
        _add_column_if_missing(conn, "events", "batch_id", "INTEGER")
        _add_column_if_missing(conn, "alerts", "assigned_to", "TEXT")
        _add_column_if_missing(conn, "alerts", "updated_at", "TEXT")
        _add_column_if_missing(conn, "alerts", "updated_by", "TEXT")


# --------------------------------------------------------------------------
# Audit log
# --------------------------------------------------------------------------

def log_action(username, action, detail=""):
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO audit_log (created_at, username, action, detail) "
            "VALUES (?, ?, ?, ?)",
            (utc_now(), username, action, detail),
        )


def get_audit_log(limit=500):
    with get_connection() as conn:
        return pd.read_sql_query(
            "SELECT created_at, username, action, detail FROM audit_log "
            "ORDER BY id DESC LIMIT ?",
            conn,
            params=(limit,),
        )


# --------------------------------------------------------------------------
# Events
# --------------------------------------------------------------------------

def create_batch(source_name, uploaded_by, row_count):
    with get_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO ingestion_batches "
            "(source_name, uploaded_by, row_count, created_at) "
            "VALUES (?, ?, ?, ?)",
            (source_name, uploaded_by, row_count, utc_now()),
        )
        return cursor.lastrowid


def finish_batch(batch_id, new_rows, duplicate_rows):
    with get_connection() as conn:
        conn.execute(
            "UPDATE ingestion_batches SET new_rows = ?, duplicate_rows = ? "
            "WHERE id = ?",
            (new_rows, duplicate_rows, batch_id),
        )


def get_batches():
    with get_connection() as conn:
        return pd.read_sql_query(
            "SELECT id, source_name, uploaded_by, row_count, new_rows, "
            "duplicate_rows, created_at FROM ingestion_batches "
            "ORDER BY id DESC",
            conn,
        )


def save_events(df, batch_id=None):
    """Insert new events, skipping duplicates. Returns the new-row count."""

    inserted = 0
    with get_connection() as conn:
        for _, row in df.iterrows():
            # A hash gives each event a stable ID.
            raw = json.dumps(row.to_dict(), default=str, sort_keys=True)
            event_id = hashlib.sha256(raw.encode()).hexdigest()

            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO events
                (event_id, timestamp, source_ip, username,
                 event_type, status, message, batch_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    str(row["timestamp"]),
                    str(row["source_ip"]),
                    str(row["username"]),
                    str(row["event_type"]),
                    str(row["status"]),
                    str(row["message"]),
                    batch_id,
                ),
            )
            inserted += cursor.rowcount
    return inserted


def get_events():
    with get_connection() as conn:
        return pd.read_sql_query(
            "SELECT * FROM events ORDER BY timestamp DESC", conn
        )


# --------------------------------------------------------------------------
# Alerts and incidents
# --------------------------------------------------------------------------

def save_alerts(alerts):
    """Insert alerts without resetting their investigation status."""

    with get_connection() as conn:
        for alert in alerts:
            conn.execute(
                """
                INSERT OR IGNORE INTO alerts
                (alert_key, rule, severity, description, source_ip,
                 username, event_count, first_seen, last_seen,
                 evidence_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["alert_key"],
                    alert["rule"],
                    alert["severity"],
                    alert["description"],
                    alert["source_ip"],
                    alert["username"],
                    alert["event_count"],
                    alert["first_seen"],
                    alert["last_seen"],
                    alert["evidence_json"],
                ),
            )


def get_alerts():
    with get_connection() as conn:
        return pd.read_sql_query(
            "SELECT * FROM alerts ORDER BY last_seen DESC", conn
        )


def update_alert_status(alert_key, status, updated_by=None):
    allowed = {"Open", "Investigating", "Resolved"}
    if status not in allowed:
        raise ValueError("Invalid alert status")

    with get_connection() as conn:
        conn.execute(
            "UPDATE alerts SET status = ?, updated_at = ?, updated_by = ? "
            "WHERE alert_key = ?",
            (status, utc_now(), updated_by, alert_key),
        )


def assign_alert(alert_key, assignee, updated_by=None):
    with get_connection() as conn:
        conn.execute(
            "UPDATE alerts SET assigned_to = ?, updated_at = ?, "
            "updated_by = ? WHERE alert_key = ?",
            (assignee or None, utc_now(), updated_by, alert_key),
        )


def add_note(alert_key, author, note):
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO incident_notes (alert_key, author, note, created_at) "
            "VALUES (?, ?, ?, ?)",
            (alert_key, author, note.strip(), utc_now()),
        )


def get_notes(alert_key):
    with get_connection() as conn:
        return pd.read_sql_query(
            "SELECT author, note, created_at FROM incident_notes "
            "WHERE alert_key = ? ORDER BY id DESC",
            conn,
            params=(alert_key,),
        )


# --------------------------------------------------------------------------
# Response actions
# --------------------------------------------------------------------------

def block_ip(ip, reason, blocked_by):
    with get_connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO blocked_ips "
            "(ip, reason, blocked_by, created_at) VALUES (?, ?, ?, ?)",
            (ip, reason, blocked_by, utc_now()),
        )


def unblock_ip(ip):
    with get_connection() as conn:
        conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))


def get_blocked_ips():
    with get_connection() as conn:
        return pd.read_sql_query(
            "SELECT ip, reason, blocked_by, created_at FROM blocked_ips "
            "ORDER BY created_at DESC",
            conn,
        )


if __name__ == "__main__":
    init_db()
    with get_connection() as connection:
        print(f"Database ready: {DB_PATH}")
        for (table,) in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ):
            count = connection.execute(
                f"SELECT COUNT(*) FROM {table}"
            ).fetchone()[0]
            print(f"  {table:<18} {count} rows")
