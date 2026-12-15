"""Registration and sign-in for Mini SOC.

Passwords are never stored. Each account keeps a salted PBKDF2-SHA256 hash.
Accounts lock for a few minutes after repeated failed sign-ins.
"""

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone

import pandas as pd

from database import get_connection, log_action, utc_now

PBKDF2_ITERATIONS = 600_000
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 5

ROLES = ("admin", "analyst", "viewer")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# --------------------------------------------------------------------------
# Password hashing
# --------------------------------------------------------------------------

def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        _, iterations, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            bytes.fromhex(salt_hex),
            int(iterations),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def password_problems(password):
    """Return a list of reasons the password is too weak (empty if OK)."""
    problems = []
    if len(password) < 8:
        problems.append("at least 8 characters")
    if not re.search(r"[A-Za-z]", password):
        problems.append("at least one letter")
    if not re.search(r"\d", password):
        problems.append("at least one number")
    return problems


# --------------------------------------------------------------------------
# Registration
# --------------------------------------------------------------------------

def register_user(full_name, username, email, password, confirm):
    """Create an account. Returns (ok, message)."""

    full_name = (full_name or "").strip()
    username = (username or "").strip()
    email = (email or "").strip().lower()

    if not USERNAME_RE.match(username):
        return False, (
            "Username must be 3-30 characters: letters, numbers, "
            "dot, dash or underscore."
        )
    if not EMAIL_RE.match(email):
        return False, "Enter a valid email address."

    problems = password_problems(password or "")
    if problems:
        return False, "Password needs " + ", ".join(problems) + "."
    if password != confirm:
        return False, "Passwords do not match."

    with get_connection() as conn:
        taken = conn.execute(
            "SELECT 1 FROM users WHERE username = ? OR email = ?",
            (username, email),
        ).fetchone()
        if taken:
            return False, (
                "That username or email is already registered. "
                "Try signing in instead."
            )

        # The first account on a fresh database becomes the administrator.
        is_first = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        role = "admin" if is_first else "analyst"

        conn.execute(
            """
            INSERT INTO users
            (username, email, full_name, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                username,
                email,
                full_name or username,
                hash_password(password),
                role,
                utc_now(),
            ),
        )

    log_action(username, "REGISTER", f"New account created with role {role}")
    suffix = " You are the first user, so you were made an admin." if is_first else ""
    return True, "Account created. Please sign in." + suffix


# --------------------------------------------------------------------------
# Sign-in
# --------------------------------------------------------------------------

def authenticate(identifier, password):
    """Check a username-or-email and password.

    Returns (user_dict, None) on success or (None, error_message).
    """
    identifier = (identifier or "").strip()
    generic_error = "Incorrect username/email or password."

    if not identifier or not password:
        return None, "Enter your username or email and your password."

    # Audit entries are written after the connection closes, because SQLite
    # allows only one writer at a time.
    audit = None
    user = None
    error = generic_error

    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identifier, identifier.lower()),
        ).fetchone()

        if row is None:
            # Spend the same time as a real check to avoid user enumeration.
            verify_password(password, hash_password("dummy-password-1"))
            audit = (identifier, "LOGIN_FAILED", "Unknown account")

        elif not row["is_active"]:
            audit = (row["username"], "LOGIN_BLOCKED", "Account disabled")
            error = "This account has been disabled. Contact an admin."

        elif (
            row["locked_until"]
            and datetime.fromisoformat(row["locked_until"])
            > datetime.now(timezone.utc)
        ):
            remaining = (
                datetime.fromisoformat(row["locked_until"])
                - datetime.now(timezone.utc)
            ).total_seconds()
            error = (
                "Too many failed attempts. "
                f"Try again in {int(remaining // 60) + 1} min."
            )

        elif not verify_password(password, row["password_hash"]):
            attempts = row["failed_attempts"] + 1
            locked_until = None
            if attempts >= MAX_FAILED_ATTEMPTS:
                locked_until = (
                    datetime.now(timezone.utc)
                    + timedelta(minutes=LOCK_MINUTES)
                ).isoformat(timespec="seconds")
                attempts = 0
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? "
                "WHERE id = ?",
                (attempts, locked_until, row["id"]),
            )
            audit = (
                row["username"],
                "LOGIN_FAILED",
                "Account locked" if locked_until else "Wrong password",
            )

        else:
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL, "
                "last_login = ? WHERE id = ?",
                (utc_now(), row["id"]),
            )
            audit = (row["username"], "LOGIN", "Signed in")
            user = {
                "id": row["id"],
                "username": row["username"],
                "email": row["email"],
                "full_name": row["full_name"],
                "role": row["role"],
            }

    if audit:
        log_action(*audit)
    return (user, None) if user else (None, error)


# --------------------------------------------------------------------------
# User management (admin)
# --------------------------------------------------------------------------

def list_users():
    with get_connection() as conn:
        return pd.read_sql_query(
            "SELECT id, username, email, full_name, role, is_active, "
            "created_at, last_login FROM users ORDER BY id",
            conn,
        )


def usernames():
    with get_connection() as conn:
        return [r["username"] for r in conn.execute(
            "SELECT username FROM users WHERE is_active = 1 ORDER BY username"
        )]


def set_role(user_id, role, acting_user):
    if role not in ROLES:
        raise ValueError("Invalid role")
    with get_connection() as conn:
        target = conn.execute(
            "SELECT username, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if target is None:
            return False, "User not found."
        if target["role"] == "admin" and role != "admin":
            admins = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' "
                "AND is_active = 1"
            ).fetchone()[0]
            if admins <= 1:
                return False, "You cannot remove the last active admin."
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    log_action(acting_user, "ROLE_CHANGED", f"{target['username']} -> {role}")
    return True, f"{target['username']} is now {role}."


def set_active(user_id, active, acting_user):
    with get_connection() as conn:
        target = conn.execute(
            "SELECT username, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if target is None:
            return False, "User not found."
        if not active and target["role"] == "admin":
            admins = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' "
                "AND is_active = 1"
            ).fetchone()[0]
            if admins <= 1:
                return False, "You cannot disable the last active admin."
        conn.execute(
            "UPDATE users SET is_active = ? WHERE id = ?",
            (1 if active else 0, user_id),
        )
    log_action(
        acting_user,
        "USER_ENABLED" if active else "USER_DISABLED",
        target["username"],
    )
    return True, f"{target['username']} {'enabled' if active else 'disabled'}."
