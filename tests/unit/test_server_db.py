"""Tests for the server SQLite schema and bootstrap."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from remote_executor.server import db


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "re.sqlite"


def _table_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {r[0] for r in rows}


class TestSchema:
    def test_creates_all_tables(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            tables = _table_names(conn)
        expected = {
            "schema_version",
            "users",
            "user_pubkeys",
            "sessions",
            "nonces",
            "challenges",
            "workers",
            "tasks",
            "artifacts",
            "audit_log",
        }
        assert expected <= tables

    def test_idempotent_bootstrap(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            v1 = db.schema_version(conn)
            db.bootstrap(conn)
            v2 = db.schema_version(conn)
        assert v1 == v2 == db.SCHEMA_VERSION

    def test_wal_mode_enabled(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"

    def test_foreign_keys_enabled(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            on = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        assert on == 1

    def test_users_unique_username(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            conn.execute(
                "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
                " VALUES (?, ?, ?, ?)",
                ("alice", "hash", "secret", "2026-01-01T00:00:00Z"),
            )
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
                    " VALUES (?, ?, ?, ?)",
                    ("alice", "h2", "s2", "2026-01-01T00:00:00Z"),
                )

    def test_user_pubkey_fk_cascades(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
                " VALUES (?, ?, ?, ?)",
                ("bob", "h", "s", "2026-01-01T00:00:00Z"),
            )
            uid = cur.lastrowid
            conn.execute(
                "INSERT INTO user_pubkeys (user_id, fingerprint, alg, pubkey_blob, label, added_at)"
                " VALUES (?,?,?,?,?,?)",
                (uid, "SHA256:xx", "ssh-ed25519", b"k", "laptop", "2026-01-01T00:00:00Z"),
            )
            conn.execute("DELETE FROM users WHERE id=?", (uid,))
            n = conn.execute("SELECT COUNT(*) FROM user_pubkeys").fetchone()[0]
        assert n == 0

    def test_workers_unique_name(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            conn.execute(
                "INSERT INTO workers (name, token_hash, register_code_hash, register_code_expires,"
                " created_at) VALUES (?,?,?,?,?)",
                ("w1", None, "rc", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
            )
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO workers (name, token_hash, register_code_hash,"
                    " register_code_expires, created_at) VALUES (?,?,?,?,?)",
                    ("w1", None, "rc2", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
                )

    def test_nonces_pk_user_nonce(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            conn.execute(
                "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
                " VALUES (?, ?, ?, ?)",
                ("a", "h", "s", "2026-01-01T00:00:00Z"),
            )
            conn.execute(
                "INSERT INTO nonces (user_id, nonce, expires_at) VALUES (?, ?, ?)",
                (1, "abc", "2026-01-01T00:00:00Z"),
            )
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO nonces (user_id, nonce, expires_at) VALUES (?, ?, ?)",
                    (1, "abc", "2026-01-01T00:00:00Z"),
                )

    def test_audit_log_append_only_fields(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            conn.execute(
                "INSERT INTO audit_log (ts, actor, action, target, key_fingerprint, metadata_json)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                ("2026-01-01T00:00:00Z", "alice", "login", "/v1/auth/login", None, "{}"),
            )
            n = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        assert n == 1

    def test_connect_returns_row_factory(self, db_path: Path) -> None:
        with db.connect(db_path) as conn:
            db.bootstrap(conn)
            row = conn.execute("SELECT 1 AS x").fetchone()
        assert row["x"] == 1
