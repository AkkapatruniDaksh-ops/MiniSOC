# Mini SOC

A small SIEM dashboard built with Streamlit, pandas, Plotly and SQLite.

## Run it

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
streamlit run app.py
```

The first time you open the app, choose **New user - Register**. The first
account created becomes the **admin**; everyone after that is an **analyst**
(admins can change roles on the Users tab). Returning users choose
**Returning user - Sign in** and can use their username or email.

## Files

| File | Purpose |
|---|---|
| `app.py` | Login/register page and the dashboard |
| `auth.py` | Registration, sign-in, password hashing, lockout, user admin |
| `database.py` | Whole database schema and every query |
| `detection_engine.py` | Detection rules |
| `log_parser.py` | CSV validation and normalisation |
| `report_generator.py` | CSV export of alerts |
| `generate_sample_logs.py` | Regenerates `data/sample_logs.csv` |

`python database.py` creates `minisoc.db` and prints the row count of every table.

## Database (`minisoc.db`, SQLite)

| Table | Holds |
|---|---|
| `users` | Accounts: salted PBKDF2-SHA256 hash, role, lockout state, last login |
| `ingestion_batches` | Every CSV import: who, when, new vs duplicate rows |
| `events` | Normalised security events (deduplicated by hash) |
| `alerts` | Detections with status, assignee, last updated by |
| `incident_notes` | Analyst notes on an alert |
| `blocked_ips` | IPs blocked as a response action |
| `audit_log` | Sign-ins, uploads, status changes, role changes |

An existing `minisoc.db` from the earlier version is upgraded in place; no data is lost.

## Roles

- **admin**: everything, plus the Users tab
- **analyst**: upload logs, change incident status, assign, add notes, block IPs
- **viewer**: read-only

## Detection rules

BRUTE_FORCE, FAILURES_THEN_SUCCESS, ADMIN_ACTIVITY, PASSWORD_SPRAYING,
EXTERNAL_PRIVILEGED_ACTION.

## Security notes

- Passwords are never stored, only salted PBKDF2 hashes.
- 5 wrong passwords lock an account for 5 minutes.
- A sign-in lasts for the browser session; refreshing the page signs you out.
- Blocking an IP records it in the database. It does not change a firewall.
