"""Server task-signing keypair persistence.

A single ed25519 keypair lives in the ``server_signing_key`` table. It is
created on first use and survives server restarts; the public part is
delivered to every worker during ``init`` and used to verify the per-task
signature on every poll response.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..shared import task_signing


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _row(conn: sqlite3.Connection):
    return conn.execute(
        "SELECT priv_pem, pub_blob, fingerprint FROM server_signing_key WHERE id=1"
    ).fetchone()


def ensure(conn: sqlite3.Connection) -> str:
    """Create the server signing key if missing. Return its fingerprint."""
    row = _row(conn)
    if row is not None:
        return row["fingerprint"]
    priv = Ed25519PrivateKey.generate()
    pem = task_signing.dump_private_pem(priv)
    pub = task_signing.public_blob(priv)
    fp = _fp_from_blob(pub)
    conn.execute(
        "INSERT INTO server_signing_key (id, priv_pem, pub_blob, fingerprint, created_at)"
        " VALUES (1, ?, ?, ?, ?)",
        (pem, pub, fp, _now_iso()),
    )
    return fp


def _fp_from_blob(blob: bytes) -> str:
    from ..shared import signing

    return signing.fingerprint_pubkey_blob(blob)


def get_private(conn: sqlite3.Connection) -> Ed25519PrivateKey:
    row = _row(conn)
    if row is None:
        raise RuntimeError("server signing key not initialised; call ensure() first")
    return task_signing.load_private_pem(row["priv_pem"])


def get_public_blob(conn: sqlite3.Connection) -> bytes:
    row = _row(conn)
    if row is None:
        raise RuntimeError("server signing key not initialised; call ensure() first")
    return bytes(row["pub_blob"])


def fingerprint(conn: sqlite3.Connection) -> str:
    row = _row(conn)
    if row is None:
        raise RuntimeError("server signing key not initialised; call ensure() first")
    return str(row["fingerprint"])
