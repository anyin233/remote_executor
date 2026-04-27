"""Worker registration & token bookkeeping."""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


class InvalidRegisterCode(Exception):
    """Raised when a worker's register code is wrong, used, or expired."""


@dataclass
class Worker:
    id: int
    name: str
    status: str | None
    current_pwd: str | None
    current_task_id: str | None
    last_poll_at: str | None


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _hash(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def create_or_replace_register_code(
    conn: sqlite3.Connection, name: str, *, ttl_sec: int
) -> str:
    code = secrets.token_urlsafe(16)
    h = _hash(code)
    expires = (datetime.now(UTC) + timedelta(seconds=ttl_sec)).isoformat().replace(
        "+00:00", "Z"
    )
    row = conn.execute("SELECT id FROM workers WHERE name=?", (name,)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO workers (name, register_code_hash, register_code_expires, created_at)"
            " VALUES (?,?,?,?)",
            (name, h, expires, _now_iso()),
        )
    else:
        # rotate: clear any existing token & set new code
        conn.execute(
            "UPDATE workers SET register_code_hash=?, register_code_expires=?,"
            " token_hash=NULL, revoked_at=NULL WHERE name=?",
            (h, expires, name),
        )
    return code


def finalize_register(
    conn: sqlite3.Connection,
    *,
    name: str,
    register_code: str,
    client_pubkey: bytes | None = None,
) -> tuple[str, int]:
    row = conn.execute(
        "SELECT id, register_code_hash, register_code_expires, token_hash"
        " FROM workers WHERE name=?",
        (name,),
    ).fetchone()
    if row is None:
        raise InvalidRegisterCode("unknown worker")
    if row["register_code_hash"] is None:
        raise InvalidRegisterCode("no pending registration")
    if row["register_code_hash"] != _hash(register_code):
        raise InvalidRegisterCode("bad register code")
    expires_at = datetime.fromisoformat(row["register_code_expires"].replace("Z", "+00:00"))
    if expires_at <= datetime.now(UTC):
        raise InvalidRegisterCode("register code expired")

    # Generate persistent worker token; clear register-code fields.
    token = secrets.token_urlsafe(32)
    conn.execute(
        "UPDATE workers SET token_hash=?, register_code_hash=NULL,"
        " register_code_expires=NULL, client_pubkey=?"
        " WHERE id=?",
        (_hash(token), client_pubkey, row["id"]),
    )
    return token, row["id"]


def get_client_pubkey(conn: sqlite3.Connection, name: str) -> bytes | None:
    row = conn.execute(
        "SELECT client_pubkey FROM workers WHERE name=? AND revoked_at IS NULL",
        (name,),
    ).fetchone()
    if row is None or row["client_pubkey"] is None:
        return None
    return bytes(row["client_pubkey"])


def lookup_by_token(conn: sqlite3.Connection, token: str) -> Worker | None:
    h = _hash(token)
    row = conn.execute(
        "SELECT id, name, status, current_pwd, current_task_id, last_poll_at, revoked_at"
        " FROM workers WHERE token_hash=?",
        (h,),
    ).fetchone()
    if row is None or row["revoked_at"] is not None:
        return None
    return Worker(
        id=row["id"],
        name=row["name"],
        status=row["status"],
        current_pwd=row["current_pwd"],
        current_task_id=row["current_task_id"],
        last_poll_at=row["last_poll_at"],
    )


def lookup_by_name(conn: sqlite3.Connection, name: str) -> Worker | None:
    row = conn.execute(
        "SELECT id, name, status, current_pwd, current_task_id, last_poll_at, revoked_at"
        " FROM workers WHERE name=?",
        (name,),
    ).fetchone()
    if row is None or row["revoked_at"] is not None:
        return None
    return Worker(
        id=row["id"],
        name=row["name"],
        status=row["status"],
        current_pwd=row["current_pwd"],
        current_task_id=row["current_task_id"],
        last_poll_at=row["last_poll_at"],
    )


def revoke(conn: sqlite3.Connection, name: str) -> None:
    conn.execute(
        "UPDATE workers SET revoked_at=?, token_hash=NULL WHERE name=?",
        (_now_iso(), name),
    )


def update_status(
    conn: sqlite3.Connection,
    *,
    name: str,
    status: str,
    current_pwd: str | None = None,
    current_task_id: str | None = None,
) -> None:
    conn.execute(
        "UPDATE workers SET status=?, current_pwd=COALESCE(?, current_pwd),"
        " current_task_id=?, last_poll_at=? WHERE name=?",
        (status, current_pwd, current_task_id, _now_iso(), name),
    )


def list_all(conn: sqlite3.Connection) -> list[Worker]:
    rows = conn.execute(
        "SELECT id, name, status, current_pwd, current_task_id, last_poll_at"
        " FROM workers WHERE revoked_at IS NULL ORDER BY name ASC"
    ).fetchall()
    return [
        Worker(
            id=r["id"],
            name=r["name"],
            status=r["status"],
            current_pwd=r["current_pwd"],
            current_task_id=r["current_task_id"],
            last_poll_at=r["last_poll_at"],
        )
        for r in rows
    ]
