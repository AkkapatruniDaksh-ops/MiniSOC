import hashlib
import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

import auth
from database import (
    add_note,
    assign_alert,
    block_ip,
    create_batch,
    finish_batch,
    get_alerts,
    get_audit_log,
    get_batches,
    get_blocked_ips,
    get_events,
    get_notes,
    init_db,
    log_action,
    save_alerts,
    save_events,
    unblock_ip,
    update_alert_status,
)
from detection_engine import detect_alerts
from log_parser import normalize_logs
from report_generator import alerts_to_csv

st.set_page_config(
    page_title="Mini SOC | SIEM Dashboard",
    page_icon=":material/security:",
    layout="wide",
)

init_db()

SIGN_IN = "Returning user - Sign in"
REGISTER = "New user - Register"
ART = "assets/soc-illustration.svg"


# ---------------------------------------------------------------------------
# Login / register page
# ---------------------------------------------------------------------------

def handle_register():
    """Callback for the Register form."""
    ok, message = auth.register_user(
        st.session_state.get("reg_name"),
        st.session_state.get("reg_username"),
        st.session_state.get("reg_email"),
        st.session_state.get("reg_password"),
        st.session_state.get("reg_confirm"),
    )
    if ok:
        # New users go straight to the sign-in form.
        st.session_state["auth_mode"] = SIGN_IN
        st.session_state["flash_success"] = message
        for key in ("reg_password", "reg_confirm"):
            st.session_state[key] = ""
    else:
        st.session_state["flash_error"] = message


def handle_sign_in():
    """Callback for the Sign-in form."""
    user, error = auth.authenticate(
        st.session_state.get("login_id"),
        st.session_state.get("login_password"),
    )
    st.session_state["login_password"] = ""
    if user:
        st.session_state["user"] = user
    else:
        st.session_state["flash_error"] = error


def show_login_page():
    left, right = st.columns([3, 2], vertical_alignment="center")

    with left:
        st.caption("SECURE ACCESS")
        st.title(":material/security: Mini SOC")
        st.write(
            "Sign in to monitor security events and investigate incidents. "
            "New here? Choose **New user** to create an account."
        )

        mode = st.radio(
            "Are you new or returning?",
            [SIGN_IN, REGISTER],
            key="auth_mode",
            horizontal=True,
        )

        if message := st.session_state.pop("flash_success", None):
            st.success(message)
        if message := st.session_state.pop("flash_error", None):
            st.error(message)

        if mode == SIGN_IN:
            with st.form("sign_in_form"):
                st.text_input("Username or email", key="login_id")
                st.text_input(
                    "Password", type="password", key="login_password"
                )
                st.form_submit_button(
                    "Sign in",
                    type="primary",
                    on_click=handle_sign_in,
                )
        else:
            with st.form("register_form"):
                st.text_input("Full name", key="reg_name")
                st.text_input(
                    "Username",
                    key="reg_username",
                    help="3-30 letters, numbers, dot, dash or underscore.",
                )
                st.text_input("Email", key="reg_email")
                st.text_input(
                    "Password",
                    type="password",
                    key="reg_password",
                    help="At least 8 characters with a letter and a number.",
                )
                st.text_input(
                    "Confirm password", type="password", key="reg_confirm"
                )
                st.form_submit_button(
                    "Create account",
                    type="primary",
                    on_click=handle_register,
                )

    with right:
        st.image(
            ART,
            alt="Shield protecting a connected network of security monitors",
            width="stretch",
        )


if "user" not in st.session_state:
    show_login_page()
    st.stop()

user = st.session_state["user"]
role = user["role"]
can_edit = role in ("admin", "analyst")
is_admin = role == "admin"

# ---------------------------------------------------------------------------
# Sidebar: account, ingestion, filters
# ---------------------------------------------------------------------------

st.sidebar.markdown(f"**{user['full_name']}**")
st.sidebar.caption(f"@{user['username']} | role: {role}")
if st.sidebar.button("Sign out", icon=":material/logout:"):
    log_action(user["username"], "LOGOUT", "Signed out")
    st.session_state.clear()
    st.rerun()

st.sidebar.divider()

with st.container(border=True):
    title_column, artwork_column = st.columns([3, 1], vertical_alignment="center")
    with title_column:
        st.caption("LIVE SECURITY MONITORING")
        st.title(":material/security: Mini SOC")
        st.write(
            "Monitor security events, investigate incidents, "
            "and review activity from one workspace."
        )
    with artwork_column:
        st.image(
            ART,
            alt="Shield protecting a connected network of security monitors",
            width="stretch",
        )

# Load the sample dataset the first time the database is empty.
if get_events().empty:
    sample_path = Path("data/sample_logs.csv")
    if sample_path.exists():
        sample = normalize_logs(pd.read_csv(sample_path))
        batch = create_batch("sample_logs.csv", "system", len(sample))
        added = save_events(sample, batch)
        finish_batch(batch, added, len(sample) - added)
        st.session_state["data_source_label"] = "Sample data"
    else:
        st.session_state["data_source_label"] = "No event data loaded"
else:
    st.session_state.setdefault(
        "data_source_label", "Stored events (sample data and CSV uploads)"
    )

st.sidebar.header("Log ingestion")

if can_edit:
    uploaded_file = st.sidebar.file_uploader(
        "Upload security logs (CSV)", type=["csv"]
    )

    if uploaded_file is not None:
        upload_hash = hashlib.sha256(uploaded_file.getvalue()).hexdigest()

        if st.session_state.get("last_imported_upload_hash") != upload_hash:
            try:
                normalized = normalize_logs(pd.read_csv(uploaded_file))
            except (
                pd.errors.EmptyDataError,
                pd.errors.ParserError,
                UnicodeDecodeError,
                ValueError,
            ) as error:
                st.sidebar.error(f"Could not import logs: {error}")
            else:
                batch = create_batch(
                    uploaded_file.name, user["username"], len(normalized)
                )
                imported = save_events(normalized, batch)
                duplicates = len(normalized) - imported
                finish_batch(batch, imported, duplicates)
                log_action(
                    user["username"],
                    "UPLOAD_LOGS",
                    f"{uploaded_file.name}: {imported} new, "
                    f"{duplicates} duplicate",
                )
                st.session_state["last_imported_upload_hash"] = upload_hash
                st.session_state["data_source_label"] = (
                    f"Uploaded CSV: {uploaded_file.name}"
                )
                st.sidebar.success(
                    f"Added {imported} new rows. "
                    f"Skipped {duplicates} duplicate rows."
                )
else:
    st.sidebar.info("Viewers cannot upload logs.")

source_column, refresh_column = st.columns([5, 1], vertical_alignment="center")
with source_column:
    st.caption(f"Data source: {st.session_state['data_source_label']}")
with refresh_column:
    st.button(
        "Refresh",
        icon=":material/refresh:",
        width="stretch",
        help="Reload events and alerts from the database.",
    )

events = get_events()

if not events.empty:
    events["timestamp"] = pd.to_datetime(
        events["timestamp"], format="mixed", utc=True, errors="coerce"
    )
    events = events.dropna(subset=["timestamp"])
    save_alerts(detect_alerts(events))

alerts = get_alerts()

st.sidebar.divider()
st.sidebar.header("Alert filters")

severity_options = ["HIGH", "MEDIUM", "LOW"]
selected_severities = st.sidebar.multiselect(
    "Severity", severity_options, default=severity_options
)
status_options = ["Open", "Investigating", "Resolved"]
selected_statuses = st.sidebar.multiselect(
    "Incident status", status_options, default=status_options
)

filtered_alerts = (
    alerts[
        alerts["severity"].isin(selected_severities)
        & alerts["status"].isin(selected_statuses)
    ]
    if not alerts.empty
    else alerts
)

# ---------------------------------------------------------------------------
# KPI cards
# ---------------------------------------------------------------------------

total_alerts = len(alerts)
open_alerts = len(alerts[alerts["status"] == "Open"]) if not alerts.empty else 0
high_alerts = len(alerts[alerts["severity"] == "HIGH"]) if not alerts.empty else 0

st.subheader("Operational overview")
st.caption("A snapshot of events and incidents currently in your workspace.")

for column, label, value, icon in zip(
    st.columns(4),
    ("Security events", "Total alerts", "Open incidents", "High severity"),
    (len(events), total_alerts, open_alerts, high_alerts),
    (
        ":material/terminal:",
        ":material/notifications:",
        ":material/pending_actions:",
        ":material/priority_high:",
    ),
):
    with column, st.container(border=True):
        st.metric(f"{icon} {label}", value)

st.subheader("Alert details")
st.caption("Alerts matching the severity and status filters in the sidebar.")

if filtered_alerts.empty:
    st.info("No alerts match your selected filters.")
else:
    display_alerts = filtered_alerts[
        [
            "rule", "source_ip", "last_seen", "severity",
            "description", "event_count", "status", "assigned_to",
        ]
    ].rename(
        columns={
            "rule": "Alert name",
            "source_ip": "Source IP",
            "last_seen": "Timestamp (UTC)",
            "severity": "Severity",
            "description": "Reason for detection",
            "event_count": "Events",
            "status": "Status",
            "assigned_to": "Assigned to",
        }
    )
    display_alerts["Timestamp (UTC)"] = pd.to_datetime(
        display_alerts["Timestamp (UTC)"], utc=True
    ).dt.strftime("%Y-%m-%d %H:%M:%S")
    st.dataframe(display_alerts, width="stretch", hide_index=True)

tab_names = [
    ":material/dashboard: Overview",
    ":material/notifications_active: Incidents",
    ":material/manage_search: Event log & reports",
    ":material/shield: Response",
    ":material/history: Activity",
]
if is_admin:
    tab_names.append(":material/group: Users")

tabs = st.tabs(tab_names)
overview_tab, incidents_tab, events_tab, response_tab, activity_tab = tabs[:5]
users_tab = tabs[5] if is_admin else None


def style_chart(fig):
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=370,
        margin={"l": 24, "r": 24, "t": 24, "b": 48, "pad": 8},
        yaxis={"title_standoff": 16, "rangemode": "tozero"},
    )
    return fig


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------

with overview_tab:
    st.subheader("Security activity")
    left, right = st.columns(2)

    with left:
        st.markdown("#### Event volume")
        st.caption("Security events recorded in each 15-minute interval.")
        if not events.empty:
            timeline = (
                events.set_index("timestamp")
                .resample("15min")
                .size()
                .reset_index(name="events")
            )
            fig = px.line(
                timeline, x="timestamp", y="events", markers=True,
                labels={"timestamp": "Time", "events": "Event count"},
            )
            fig.update_traces(line_color="#38bdf8", marker_size=7)
            with st.container(border=True):
                st.plotly_chart(
                    style_chart(fig),
                    width="stretch",
                    alt="Line chart of event counts over time",
                )
        else:
            st.info("No security events available.")

    with right:
        st.markdown("#### Alert severity")
        st.caption("Detected alerts grouped by severity level.")
        if not alerts.empty:
            counts = alerts.groupby("severity").size().reset_index(name="count")
            fig = px.bar(
                counts, x="severity", y="count", color="severity",
                color_discrete_map={
                    "HIGH": "#f87171", "MEDIUM": "#fbbf24", "LOW": "#38bdf8",
                },
                category_orders={"severity": severity_options},
                labels={"severity": "Severity", "count": "Alert count"},
            )
            fig.update_layout(showlegend=False)
            with st.container(border=True):
                st.plotly_chart(
                    style_chart(fig),
                    width="stretch",
                    alt="Bar chart of alert counts by severity",
                )
        else:
            st.info("No alerts detected yet.")

    if not events.empty:
        top_left, top_right = st.columns(2)
        failed = events[
            (events["event_type"] == "LOGIN") & (events["status"] == "FAILED")
        ]
        with top_left:
            st.markdown("#### Top sources of failed logins")
            if failed.empty:
                st.info("No failed logins recorded.")
            else:
                top_ips = (
                    failed.groupby("source_ip").size()
                    .sort_values(ascending=False).head(8)
                    .reset_index(name="failures")
                )
                fig = px.bar(
                    top_ips, x="failures", y="source_ip", orientation="h",
                    labels={"failures": "Failed logins", "source_ip": "Source IP"},
                )
                fig.update_traces(marker_color="#f87171")
                fig.update_layout(yaxis={"autorange": "reversed"})
                with st.container(border=True):
                    st.plotly_chart(
                        style_chart(fig), width="stretch",
                        alt="Horizontal bar chart of IPs with most failed logins",
                    )
        with top_right:
            st.markdown("#### Events by type and result")
            mix = events.groupby(["event_type", "status"]).size().reset_index(name="count")
            fig = px.bar(
                mix, x="event_type", y="count", color="status",
                labels={"event_type": "Event type", "count": "Events"},
            )
            with st.container(border=True):
                st.plotly_chart(
                    style_chart(fig), width="stretch",
                    alt="Stacked bar chart of events by type and result",
                )

# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

with incidents_tab:
    st.subheader("Investigate an alert")

    if filtered_alerts.empty:
        st.info("No matching alerts are available to investigate.")
    else:
        alert_options = {
            f"{row['severity']} | {row['rule']} | "
            f"{row['source_ip']} | {row['alert_key'][:8]}": row["alert_key"]
            for _, row in filtered_alerts.iterrows()
        }
        selected_label = st.selectbox("Select an incident", list(alert_options))
        selected_key = alert_options[selected_label]
        selected_alert = alerts[alerts["alert_key"] == selected_key].iloc[0]

        with st.container(border=True):
            st.markdown(f"**Description:** {selected_alert['description']}")
            d_left, d_right = st.columns(2)
            d_left.write(f"**Source IP:** {selected_alert['source_ip']}")
            d_left.write(f"**Username:** {selected_alert['username']}")
            d_left.write(f"**Assigned to:** {selected_alert['assigned_to'] or 'Unassigned'}")
            d_right.write(f"**Rule:** {selected_alert['rule']}")
            d_right.write(f"**Severity:** {selected_alert['severity']}")
            d_right.write(f"**Current status:** {selected_alert['status']}")

            with st.expander("View event evidence"):
                st.dataframe(
                    pd.DataFrame(json.loads(selected_alert["evidence_json"])),
                    width="stretch",
                    hide_index=True,
                )

            if can_edit:
                s_col, a_col = st.columns(2)
                new_status = s_col.selectbox(
                    "Update incident status",
                    status_options,
                    index=status_options.index(selected_alert["status"]),
                )
                assignees = [""] + auth.usernames()
                current = selected_alert["assigned_to"] or ""
                new_assignee = a_col.selectbox(
                    "Assign to",
                    assignees,
                    index=assignees.index(current) if current in assignees else 0,
                    format_func=lambda name: name or "Unassigned",
                )

                if st.button("Save incident changes"):
                    if new_status != selected_alert["status"]:
                        update_alert_status(selected_key, new_status, user["username"])
                        log_action(
                            user["username"], "ALERT_STATUS",
                            f"{selected_key[:8]} -> {new_status}",
                        )
                    if new_assignee != current:
                        assign_alert(selected_key, new_assignee, user["username"])
                        log_action(
                            user["username"], "ALERT_ASSIGNED",
                            f"{selected_key[:8]} -> {new_assignee or 'unassigned'}",
                        )
                    st.success("Incident updated.")
                    st.rerun()
            else:
                st.info("Viewers can read incidents but not change them.")

        st.markdown("#### Investigation notes")
        if can_edit:
            with st.form("note_form", clear_on_submit=True):
                note = st.text_area("Add a note")
                if st.form_submit_button("Add note") and note.strip():
                    add_note(selected_key, user["username"], note)
                    log_action(user["username"], "NOTE_ADDED", selected_key[:8])
                    st.rerun()

        notes = get_notes(selected_key)
        if notes.empty:
            st.caption("No notes yet.")
        else:
            for _, n in notes.iterrows():
                with st.container(border=True):
                    st.caption(f"{n['author']} | {n['created_at']}")
                    st.write(n["note"])

# ---------------------------------------------------------------------------
# Event log and reports
# ---------------------------------------------------------------------------

with events_tab:
    st.subheader("Security event log")

    if not events.empty:
        search = st.text_input("Search by IP, username, event type, or message")
        visible = events.copy()
        if search:
            mask = visible.astype(str).apply(
                lambda col: col.str.contains(search, case=False, na=False)
            ).any(axis=1)
            visible = visible[mask]

        st.dataframe(
            visible[["timestamp", "source_ip", "username",
                     "event_type", "status", "message"]],
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No security events available.")

    st.subheader("Import history")
    batches = get_batches()
    if batches.empty:
        st.caption("No imports yet.")
    else:
        st.dataframe(batches, width="stretch", hide_index=True)

    st.subheader("Export incident report")
    st.download_button(
        "Download alerts as CSV",
        data=alerts_to_csv(alerts),
        file_name="minisoc_incident_report.csv",
        mime="text/csv",
    )

# ---------------------------------------------------------------------------
# Response
# ---------------------------------------------------------------------------

with response_tab:
    st.subheader("Blocked IP addresses")
    st.caption(
        "Blocking records the address in the database as a response action. "
        "Connect this list to your firewall to enforce it."
    )

    if can_edit:
        candidate_ips = sorted(alerts["source_ip"].unique()) if not alerts.empty else []
        b_left, b_right = st.columns([2, 3])
        ip_to_block = b_left.selectbox(
            "IP from an alert", [""] + candidate_ips, key="block_ip_choice"
        )
        manual_ip = b_left.text_input("...or enter an IP manually")
        reason = b_right.text_input("Reason", key="block_reason")
        target = (manual_ip or ip_to_block).strip()
        if st.button("Block IP", disabled=not target):
            block_ip(target, reason or "Blocked from dashboard", user["username"])
            log_action(user["username"], "IP_BLOCKED", target)
            st.success(f"{target} blocked.")
            st.rerun()

    blocked = get_blocked_ips()
    if blocked.empty:
        st.info("No IP addresses are blocked.")
    else:
        st.dataframe(blocked, width="stretch", hide_index=True)
        if can_edit:
            to_unblock = st.selectbox("Unblock an IP", blocked["ip"])
            if st.button("Unblock"):
                unblock_ip(to_unblock)
                log_action(user["username"], "IP_UNBLOCKED", to_unblock)
                st.rerun()

# ---------------------------------------------------------------------------
# Activity (audit log)
# ---------------------------------------------------------------------------

with activity_tab:
    st.subheader("Audit log")
    st.caption("Sign-ins, uploads, and every change made to an incident.")
    audit = get_audit_log()
    if audit.empty:
        st.info("No activity recorded yet.")
    else:
        st.dataframe(audit, width="stretch", hide_index=True)

# ---------------------------------------------------------------------------
# User management (admins only)
# ---------------------------------------------------------------------------

if users_tab is not None:
    with users_tab:
        st.subheader("User management")
        users = auth.list_users()
        st.dataframe(
            users.drop(columns=["id"]), width="stretch", hide_index=True
        )

        labels = {f"{r.username} ({r.role})": r.id for r in users.itertuples()}
        picked = st.selectbox("Select a user", list(labels))
        picked_id = labels[picked]
        picked_row = users[users["id"] == picked_id].iloc[0]

        u_left, u_right = st.columns(2)
        new_role = u_left.selectbox(
            "Role", list(auth.ROLES),
            index=list(auth.ROLES).index(picked_row["role"]),
        )
        if u_left.button("Save role"):
            ok, msg = auth.set_role(picked_id, new_role, user["username"])
            (st.success if ok else st.error)(msg)
            if ok:
                st.rerun()

        active = bool(picked_row["is_active"])
        if u_right.button("Disable account" if active else "Enable account"):
            ok, msg = auth.set_active(picked_id, not active, user["username"])
            (st.success if ok else st.error)(msg)
            if ok:
                st.rerun()
