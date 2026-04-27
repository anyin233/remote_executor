"""User & pubkey CRUD helpers."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone

from ..shared import signing
from . import auth


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class UserRow:
    id: int
    username: str
    password_hash: str
    totp_secret: str
    recovery_codes_hash: list[str]
    revoked_at: str | None


def create_user(
    conn: sqlite3.Connection, *, username: str, password: str
) -> tuple[int, str, list[str]]:
    """Create a user. Returns (user_id, totp_secret, plaintext_recovery_codes)."""
    pw_hash = auth.hash_password(password)
    secret = auth.generate_totp_secret()
    plain, hashes = auth.generate_recovery_codes(n=10)
    cur = conn.execute(
        "INSERT INTO users (username, password_hash, totp_secret_enc, recovery_codes_hash,"
        " created_at) VALUES (?,?,?,?,?)",
        (username, pw_hash, secret, json.dumps(hashes), _now_iso()),
    )
    return cur.lastrowid, secret, plain


def get_user(conn: sqlite3.Connection, username: str) -> UserRow | None:
    r = conn.execute(
        "SELECT id, username, password_hash, totp_secret_enc, recovery_codes_hash, revoked_at"
        " FROM users WHERE username=?",
        (username,),
    ).fetchone()
    if r is None:
        return None
    return UserRow(
        id=r["id"],
        username=r["username"],
        password_hash=r["password_hash"],
        totp_secret=r["totp_secret_enc"],
        recovery_codes_hash=json.loads(r["recovery_codes_hash"] or "[]"),
        revoked_at=r["revoked_at"],
    )


def revoke_user(conn: sqlite3.Connection, username: str) -> None:
    conn.execute(
        "UPDATE users SET revoked_at=? WHERE username=?",
        (_now_iso(), username),
    )


def set_password(conn: sqlite3.Connection, username: str, new_password: str) -> None:
    conn.execute(
        "UPDATE users SET password_hash=? WHERE username=?",
        (auth.hash_password(new_password), username),
    )


def add_pubkey(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    pubkey_blob: bytes,
    label: str | None = None,
) -> str:
    parsed = signing.parse_pubkey_blob(pubkey_blob)
    fp = signing.fingerprint_pubkey_blob(pubkey_blob)
    conn.execute(
        "INSERT INTO user_pubkeys (user_id, fingerprint, alg, pubkey_blob, label, added_at)"
        " VALUES (?,?,?,?,?,?)",
        (user_id, fp, parsed.alg, pubkey_blob, label, _now_iso()),
    )
    return fp


def list_pubkeys(conn: sqlite3.Connection, user_id: int) -> list[dict]:
    rows = conn.execute(
        "SELECT fingerprint, alg, label, added_at, revoked_at FROM user_pubkeys"
        " WHERE user_id=? ORDER BY added_at ASC",
        (user_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def revoke_pubkey(conn: sqlite3.Connection, user_id: int, fingerprint: str) -> bool:
    cur = conn.execute(
        "UPDATE user_pubkeys SET revoked_at=? WHERE user_id=? AND fingerprint=?",
        (_now_iso(), user_id, fingerprint),
    )
    return cur.rowcount > 0
