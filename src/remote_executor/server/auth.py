"""Authentication & per-request signature verification.

This module owns:
- Argon2id password hashing
- TOTP RFC 6238 with ±1 step window
- Recovery-code generation/consumption
- Session token issue / lookup / revoke
- Login challenge issue / one-shot consume
- Nonce one-shot consume + purge
- ``verify_signed_request`` — the canonical pipeline that protects every
  ctl→server business request (design §7.2)

It performs no I/O beyond the SQLite connection passed in.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from ..shared import constants, signing

_PH = PasswordHasher()


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------


class AuthError(Exception):
    """Authentication failure. The ``reason`` is recorded in audit log."""

    def __init__(self, reason: str, message: str | None = None):
        self.reason = reason
        super().__init__(message or reason)


# --------------------------------------------------------------------------
# Password
# --------------------------------------------------------------------------


def hash_password(plain: str) -> str:
    return _PH.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return _PH.verify(hashed, plain)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


# --------------------------------------------------------------------------
# TOTP
# --------------------------------------------------------------------------


def generate_totp_secret() -> str:
    """RFC 4648 base32 secret of 160 bits (matches Google Authenticator)."""
    return pyotp.random_base32()


def verify_totp(secret: str, code: str) -> bool:
    """Verify with ±1 step (30s) window per design."""
    try:
        return pyotp.TOTP(secret).verify(code, valid_window=1)
    except Exception:
        return False


# --------------------------------------------------------------------------
# Recovery codes
# --------------------------------------------------------------------------


def _hash_recovery(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def generate_recovery_codes(n: int = 10) -> tuple[list[str], list[str]]:
    """Return (plain_codes, hashes). Caller stores hashes only."""
    codes = [secrets.token_urlsafe(10) for _ in range(n)]
    return codes, [_hash_recovery(c) for c in codes]


def consume_recovery_code(code: str, hashes: list[str]) -> tuple[bool, list[str]]:
    h = _hash_recovery(code)
    if h not in hashes:
        return False, hashes
    return True, [x for x in hashes if x != h]


# --------------------------------------------------------------------------
# Session token
# --------------------------------------------------------------------------


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _from_iso(s: str) -> datetime:
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s)


@dataclass
class Session:
    user_id: int
    fingerprint: str
    expires_at: datetime
    token_hash: str


def issue_session(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    fingerprint: str,
    ttl: timedelta | None = None,
) -> tuple[str, datetime]:
    if ttl is None:
        ttl = timedelta(hours=constants.SESSION_TTL_HOURS_DEFAULT)
    token = secrets.token_urlsafe(32)
    h = _hash_token(token)
    now = _now()
    expires = now + ttl
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, fingerprint, created_at, expires_at)"
        " VALUES (?,?,?,?,?)",
        (h, user_id, fingerprint, _iso(now), _iso(expires)),
    )
    return token, expires


def lookup_session(conn: sqlite3.Connection, token: str) -> Session | None:
    h = _hash_token(token)
    row = conn.execute(
        "SELECT user_id, fingerprint, expires_at, revoked_at FROM sessions WHERE token_hash=?",
        (h,),
    ).fetchone()
    if row is None:
        return None
    if row["revoked_at"] is not None:
        return None
    expires = _from_iso(row["expires_at"])
    if expires <= _now():
        return None
    return Session(
        user_id=row["user_id"],
        fingerprint=row["fingerprint"],
        expires_at=expires,
        token_hash=h,
    )


def revoke_session(conn: sqlite3.Connection, token: str) -> None:
    h = _hash_token(token)
    conn.execute("UPDATE sessions SET revoked_at=? WHERE token_hash=?", (_iso(_now()), h))


# --------------------------------------------------------------------------
# Login challenge
# --------------------------------------------------------------------------


@dataclass
class IssuedChallenge:
    challenge: str
    expires_at: datetime


def issue_challenge(conn: sqlite3.Connection, *, ttl_sec: int | None = None) -> IssuedChallenge:
    ttl = ttl_sec if ttl_sec is not None else constants.CHALLENGE_TTL_SEC
    ch = secrets.token_urlsafe(16)
    expires = _now() + timedelta(seconds=ttl)
    conn.execute(
        "INSERT INTO challenges (challenge, expires_at, used_at) VALUES (?,?,NULL)",
        (ch, _iso(expires)),
    )
    return IssuedChallenge(challenge=ch, expires_at=expires)


def consume_challenge(conn: sqlite3.Connection, challenge: str) -> bool:
    row = conn.execute(
        "SELECT expires_at, used_at FROM challenges WHERE challenge=?", (challenge,)
    ).fetchone()
    if row is None:
        return False
    if row["used_at"] is not None:
        return False
    if _from_iso(row["expires_at"]) <= _now():
        return False
    conn.execute(
        "UPDATE challenges SET used_at=? WHERE challenge=? AND used_at IS NULL",
        (_iso(_now()), challenge),
    )
    return True


# --------------------------------------------------------------------------
# Nonce cache
# --------------------------------------------------------------------------


def consume_nonce(
    conn: sqlite3.Connection, *, user_id: int, nonce: str, ttl_sec: int
) -> bool:
    """Atomically insert ``(user_id, nonce)``; return True iff it did not exist."""
    expires = _now() + timedelta(seconds=ttl_sec)
    try:
        conn.execute(
            "INSERT INTO nonces (user_id, nonce, expires_at) VALUES (?,?,?)",
            (user_id, nonce, _iso(expires)),
        )
        return True
    except sqlite3.IntegrityError:
        return False


def purge_expired_nonces(conn: sqlite3.Connection) -> int:
    cur = conn.execute("DELETE FROM nonces WHERE expires_at<?", (_iso(_now()),))
    return cur.rowcount


# --------------------------------------------------------------------------
# Per-request signature verification (the heart of §7.2)
# --------------------------------------------------------------------------


def verify_signed_request(
    conn: sqlite3.Connection,
    *,
    session_token: str,
    method: str,
    path: str,
    timestamp: int,
    nonce: str,
    key_fingerprint: str,
    signature_b64: str,
    body: bytes,
    now: int | None = None,
) -> Session:
    """Run the full §7.2 verification pipeline. Raise ``AuthError`` on any
    failure with a stable ``reason`` string for the audit log."""

    actual_now = int(time.time()) if now is None else now

    # 0. session must exist & be alive
    sess = lookup_session(conn, session_token)
    if sess is None:
        raise AuthError("no_session")

    # 1. timestamp window
    if abs(actual_now - timestamp) > constants.TIMESTAMP_SKEW_SEC:
        raise AuthError("clock_skew")

    # 2. session-bound fingerprint must match
    if sess.fingerprint != key_fingerprint:
        raise AuthError("fp_session_mismatch")

    # 3. fingerprint must belong to user, not revoked
    row = conn.execute(
        "SELECT alg, pubkey_blob, revoked_at FROM user_pubkeys"
        " WHERE user_id=? AND fingerprint=?",
        (sess.user_id, key_fingerprint),
    ).fetchone()
    if row is None:
        raise AuthError("unknown_fp")
    if row["revoked_at"] is not None:
        raise AuthError("revoked_fp")

    # 4. nonce must be fresh (atomic insert against (user_id, nonce))
    if not consume_nonce(conn, user_id=sess.user_id, nonce=nonce, ttl_sec=constants.NONCE_TTL_SEC):
        raise AuthError("replay")

    # 5. verify SSH signature against canonical bytes
    canonical = signing.canonical_string(method, path, timestamp, nonce, body)
    try:
        sig_wire = base64.b64decode(signature_b64, validate=False)
    except Exception as e:
        raise AuthError("bad_sig") from e
    try:
        signing.verify_ssh_wire_signature(
            pubkey_blob=row["pubkey_blob"],
            signature_wire=sig_wire,
            message=canonical,
        )
    except (signing.SignatureVerifyError, signing.UnsupportedKeyAlgorithm, ValueError) as e:
        raise AuthError("bad_sig") from e

    return sess
