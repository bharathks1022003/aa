"""Password hashing, login, registration, and permission checks."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import asdict

import sqlite3

from database.db_manager import append_audit_log, create_user, get_role, get_user_by_email, utc_now
from database.models import Role, User


HASH_ALGORITHM = "pbkdf2_sha256"
HASH_ITERATIONS = 240_000


def hash_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, HASH_ITERATIONS).hex()
    return f"{HASH_ALGORITHM}${HASH_ITERATIONS}${salt.hex()}${digest}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_hex, expected = encoded.split("$", 3)
        if algorithm != HASH_ALGORITHM:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def authenticate_user(conn: sqlite3.Connection, email: str, password: str) -> tuple[User, Role] | None:
    user = get_user_by_email(conn, email)
    if not user or not verify_password(password, user.password_hash):
        return None
    role = get_role(conn, user.role_id)
    if not role:
        return None
    conn.execute("UPDATE users SET last_login = ? WHERE user_id = ?", (utc_now(), user.user_id))
    conn.commit()
    return user, role


def register_user(
    conn: sqlite3.Connection,
    full_name: str,
    email: str,
    password: str,
    role_id: str,
    department: str,
    actor_email: str = "self-service@cloudguard.io",
) -> str:
    """Create a user, defaulting to the least-privileged auditor role."""

    if not full_name.strip() or "@" not in email:
        raise ValueError("Enter a full name and a valid email address.")
    if get_user_by_email(conn, email):
        raise ValueError("That email address is already registered.")
    role = get_role(conn, role_id)
    if not role:
        raise ValueError("The selected role does not exist.")
    user_id = create_user(conn, full_name, email, hash_password(password), role_id, department or "Unassigned")
    append_audit_log(conn, actor_email, "Self-Service", "USER_REGISTERED", user_id, f"Registered {email} as {role.role_name}.")
    return user_id


def has_permission(role: Role, permission: str) -> bool:
    """Return whether a role has one of the declared capability flags."""

    return bool(getattr(role, permission, False))


def role_summary(role: Role) -> dict[str, bool | str]:
    return asdict(role)


def require_permission(role: Role, permission: str) -> None:
    if not has_permission(role, permission):
        raise PermissionError(f"{role.role_name} does not have {permission.replace('can_', '').replace('_', ' ')} permission.")
