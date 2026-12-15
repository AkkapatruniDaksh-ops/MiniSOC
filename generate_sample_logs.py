
import random
from datetime import datetime, timedelta, timezone

import pandas as pd

random.seed(42)

OUTPUT = "data/sample_logs.csv"

users = ["alice", "bob", "charlie", "admin", "student"]
normal_ips = ["192.168.1.10", "192.168.1.11", "10.0.0.5"]
suspicious_ips = ["203.0.113.25", "198.51.100.42"]

now = datetime.now(timezone.utc)
events = []

def add_event(timestamp, ip, username, event_type, status, message):
    events.append({
        "timestamp": timestamp.isoformat(),
        "source_ip": ip,
        "username": username,
        "event_type": event_type,
        "status": status,
        "message": message,
    })

# Ordinary successful logins
for i in range(35):
    add_event(
        now - timedelta(minutes=random.randint(1, 180)),
        random.choice(normal_ips),
        random.choice(users),
        "LOGIN",
        "SUCCESS",
        "User authenticated successfully",
    )

# Failed logins from different sources
for i in range(12):
    add_event(
        now - timedelta(minutes=random.randint(1, 90)),
        random.choice(normal_ips + suspicious_ips),
        random.choice(users),
        "LOGIN",
        "FAILED",
        "Invalid password",
    )

# Simulated brute-force burst from one IP
burst_start = now - timedelta(minutes=8)

for i in range(8):
    add_event(
        burst_start + timedelta(seconds=i * 20),
        "203.0.113.25",
        "admin",
        "LOGIN",
        "FAILED",
        "Repeated authentication failure",
    )

# A successful login after the failed attempts
add_event(
    now - timedelta(minutes=6),
    "203.0.113.25",
    "admin",
    "LOGIN",
    "SUCCESS",
    "Successful authentication after repeated failures",
)

# Suspicious privileged action
add_event(
    now - timedelta(minutes=4),
    "198.51.100.42",
    "admin",
    "PRIVILEGED_ACTION",
    "SUCCESS",
    "Administrator privilege used",
)

# A normal logout
add_event(
    now - timedelta(minutes=2),
    "192.168.1.10",
    "alice",
    "LOGOUT",
    "SUCCESS",
    "User logged out",
)

df = pd.DataFrame(events)
df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)

df = df.sort_values("timestamp")
df.to_csv(OUTPUT, index=False)

print(f"Generated {len(df)} sample events: {OUTPUT}")