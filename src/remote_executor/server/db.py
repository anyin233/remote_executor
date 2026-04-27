"""SQLite schema and bootstrap for the Remote Executor server.

Single-file SQLite, WAL mode. Connections are wrapped in a context manager and
return ``Row`` objects (dict-style access). Foreign keys are enforced.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1


_SCHEMA_SQL = r"""
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS users (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    username          TEXT NOT NULL UNIQUE,
    password_hash     TEXT NOT NULL,
    totp_secret_enc   TEXT NOT NULL,
    recovery_codes_hash TEXT,           -- JSON array of hashes; NULL until set
    created_at        TEXT NOT NULL,
    revoked_at        TEXT
);

CREATE TABLE IF NOT EXISTS user_pubkeys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fingerprint  TEXT NOT NULL,            -- "SHA256:<base64url>"
    alg          TEXT NOT NULL,            -- ssh-ed25519 / rsa-sha2-512
    pubkey_blob  BLOB NOT NULL,            -- raw ssh public-key wire format
    label        TEXT,
    added_at     TEXT NOT NULL,
    revoked_at   TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_pubkeys_fp
    ON user_pubkeys(user_id, fingerprint);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fingerprint  TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    revoked_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS nonces (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    nonce       TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    PRIMARY KEY (user_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_nonces_exp ON nonces(expires_at);

CREATE TABLE IF NOT EXISTS challenges (
    challenge   TEXT PRIMARY KEY,
    expires_at  TEXT NOT NULL,
    used_at     TEXT
);
CREATE INDEX IF NOT EXISTS idx_challenges_exp ON challenges(expires_at);

CREATE TABLE IF NOT EXISTS workers (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    name                     TEXT NOT NULL UNIQUE,
    token_hash               TEXT,
    register_code_hash       TEXT,
    register_code_expires    TEXT,
    last_poll_at             TEXT,
    current_pwd              TEXT,
    current_task_id          TEXT,
    status                   TEXT,             -- IDLE / BUSY / OFFLINE
    created_at               TEXT NOT NULL,
    revoked_at               TEXT
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id          TEXT PRIMARY KEY,
    worker_name      TEXT NOT NULL,
    submitter        TEXT NOT NULL,
    kind             TEXT NOT NULL,         -- command / script / fetch
    payload          TEXT NOT NULL,
    collect_json     TEXT NOT NULL,         -- JSON list[str]
    limits_json      TEXT NOT NULL,         -- JSON TaskLimits
    state            TEXT NOT NULL,
    submitted_at     TEXT NOT NULL,
    started_at       TEXT,
    finished_at      TEXT,
    exit_code        INTEGER,
    final_pwd        TEXT,
    error            TEXT,
    fetch_path       TEXT,
    purged           INTEGER NOT NULL DEFAULT 0,  -- bool
    last_access_at   TEXT,                  -- for LRU GC
    cancel_requested INTEGER NOT NULL DEFAULT 0   -- bool
);
CREATE INDEX IF NOT EXISTS idx_tasks_worker_state ON tasks(worker_name, state);
CREATE INDEX IF NOT EXISTS idx_tasks_submitted_at ON tasks(submitted_at);

CREATE TABLE IF NOT EXISTS artifacts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    sha256      TEXT NOT NULL,
    blob_path   TEXT NOT NULL                -- relative path under data_dir
);
CREATE INDEX IF NOT EXISTS idx_artifacts_task ON artifacts(task_id);

CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              TEXT NOT NULL,
    actor           TEXT,                    -- "user:<name>" or "worker:<name>" or NULL
    action          TEXT NOT NULL,
    target          TEXT,
    key_fingerprint TEXT,
    metadata_json   TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
"""


def connect(path: Path | str) -> sqlite3.Connection:
    """Open an SQLite connection with WAL, foreign keys, and Row factory."""

    conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def bootstrap(conn: sqlite3.Connection) -> None:
    """Create schema if not present; idempotent."""

    conn.executescript(_SCHEMA_SQL)
    cur = conn.execute("SELECT version FROM schema_version")
    row = cur.fetchone()
    if row is None:
        conn.execute("INSERT INTO schema_version (version) VALUES (?)", (SCHEMA_VERSION,))
    elif row["version"] != SCHEMA_VERSION:  # pragma: no cover -- v1 only
        # Future migrations would go here.
        raise RuntimeError(f"unsupported schema version {row['version']}")


def schema_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT version FROM schema_version").fetchone()
    if row is None:
        return 0
    return int(row["version"])


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a block in an explicit BEGIN/COMMIT (rollback on exception)."""

    conn.execute("BEGIN")
    try:
        yield conn
    except Exception:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")
