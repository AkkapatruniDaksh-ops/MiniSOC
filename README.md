# MiniSOC — Security Information and Event Management

A Python-based Mini Security Operations Center (MiniSOC) dashboard for security event ingestion, rule-based threat detection, alert monitoring, security analytics, and incident investigation.

## Overview

MiniSOC is an educational cybersecurity project that demonstrates essential Security Operations Center (SOC) workflows through a centralized web dashboard.

The application processes stored security events from sample datasets and CSV uploads, evaluates events against detection rules, generates alerts, and provides tools for analysts to investigate and manage incidents.

## Core Features

### Security Monitoring Dashboard
- Security event overview
- Total alert and open incident tracking
- High-severity alert monitoring
- Detailed alert information
- Dashboard refresh functionality

### Security Analytics
- Security event volume over time
- Alert severity distribution
- Top sources of failed login activity
- Event analysis by type and result
- Interactive visualizations

### Log Ingestion and Processing
- CSV-based security log uploads
- Input validation and normalization
- Duplicate event handling
- Stored event management
- Sample log generation

### Detection Engineering

MiniSOC includes the following detection rules:

| Detection Rule | Purpose |
|---|---|
| BRUTE_FORCE | Identifies repeated failed authentication attempts |
| FAILURES_THEN_SUCCESS | Detects successful login activity following multiple failures |
| ADMIN_ACTIVITY | Identifies privileged administrator activity |
| PASSWORD_SPRAYING | Detects suspicious authentication attempts across accounts |
| EXTERNAL_PRIVILEGED_ACTION | Identifies privileged actions involving external sources |

### Incident Investigation
- Select and investigate generated alerts
- Review associated event evidence
- Update incident status
- Assign incidents to analysts
- Record investigation notes
- Track incident activity

### User and Access Management

MiniSOC supports three user roles:

| Role | Permissions |
|---|---|
| Admin | Full access, including user management |
| Analyst | Log uploads, incident updates, assignments, notes, and response actions |
| Viewer | Read-only access |

The first registered account becomes the administrator. Subsequent accounts are created as analysts.

### Security Controls
- Salted PBKDF2-SHA256 password hashing
- Account lockout after five incorrect password attempts
- Five-minute lockout period
- Browser-session-based sign-in
- Audit logging for important activities
- Role-based access control

## System Architecture

```mermaid
flowchart TD
    A[Sample Security Logs]
    B[CSV Upload]
    C[Log Parser]
    D[Detection Engine]
    E[(SQLite Database)]
    F[Streamlit Dashboard]
    G[Security Analytics]
    H[Alert Management]
    I[Incident Investigation]
    J[Report Export]

    A --> C
    B --> C
    C --> D
    C --> E
    D --> E
    E --> F
    F --> G
    F --> H
    F --> I
    F --> J
```

*Conceptual architecture of the MiniSOC event-processing and investigation workflow.*

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application development |
| Streamlit | Interactive web dashboard |
| Pandas | Data processing |
| Plotly | Security data visualization |
| SQLite | Persistent application database |

## Project Structure

```text
MiniSOC/
│
├── .streamlit/
│   └── config.toml
│
├── assets/
│   └── soc-illustration.svg
│
├── data/
│   └── sample_logs.csv
│
├── app.py
├── auth.py
├── database.py
├── detection_engine.py
├── generate_sample_logs.py
├── log_parser.py
├── report_generator.py
│
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation and Setup

### Prerequisites
- Python 3.9 or later
- Git
- Visual Studio Code (recommended)

### 1. Clone the repository

```bash
git clone https://github.com/AkkapatruniDaksh-ops/MiniSOC.git
cd MiniSOC
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
source .venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Start MiniSOC

```bash
streamlit run app.py
```

Open the local URL provided by Streamlit in your browser.

## Database

MiniSOC uses SQLite for persistent storage.

| Table | Description |
|---|---|
| users | User accounts, roles, password hashes, and lockout information |
| ingestion_batches | CSV import history |
| events | Normalized and deduplicated security events |
| alerts | Generated detections and incident information |
| incident_notes | Analyst investigation notes |
| blocked_ips | IP addresses recorded through the blocking response action |
| audit_log | Recorded security and administrative activities |

The database initialization script supports upgrading an existing database schema.

## Running Database Initialization

To initialize the database manually:

```bash
python database.py
```

## Project Limitations

- Uses stored events, sample datasets, and CSV uploads rather than a live external log collection pipeline.
- IP blocking records an action in the application database; it does not configure an operating-system firewall.
- Detection capabilities depend on the implemented detection rules and available event data.
- This project is intended for educational and demonstration purposes.

## Future Enhancements

- Live network and system log integration
- Advanced anomaly detection
- Threat intelligence enrichment
- Automated incident prioritization
- Additional detection rules
- Improved security reporting
- Integration with external security tools

## Learning Objectives

This project explores practical cybersecurity concepts, including:

- SIEM fundamentals
- Security log analysis
- Detection engineering
- Authentication security
- Role-based access control
- Incident investigation
- Security event visualization
- Database-backed security applications

## Disclaimer

MiniSOC is an educational cybersecurity project and is not a replacement for enterprise-grade SIEM platforms.

Use only synthetic, authorized, or otherwise permitted security data.

## Author

**Daksh Akkapatruni**

B.Tech Cybersecurity Student

- GitHub: [AkkapatruniDaksh-ops](https://github.com/AkkapatruniDaksh-ops)
- LinkedIn: [Daksh Akkapatruni](https://linkedin.com/in/daksh-akkapatruni-b927b5382)