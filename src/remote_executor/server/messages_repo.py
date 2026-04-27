"""Per-user controller message inbox.

Each user has a queue of asynchronous events the server wants to surface to
them: terminal task states (COMPLETED / FAILED / CANCELLED / TIMEOUT),
worker errors (bad task signature, kill timeout, ...), or server-internal
events. ``ctl events`` (or any other consumer) drains the queue.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass
class Message:
    id: int
    user_id: int
    kind: str
    task_id: str | None
    worker_name: str | None
    error: str | None
    payload: dict[str, Any]
    created_at: str
    read_at: str | None


def _row(r: sqlite3.Row) -> Message:
    return Message(
        id=r["id"],
        user_id=r["user_id"],
        kind=r["kind"],
        task_id=r["task_id"],
        worker_name=r["worker_name"],
        error=r["error"],
        payload=json.loads(r["payload_json"] or "{}"),
        created_at=r["created_at"],
        read_at=r["read_at"],
    )


def enqueue(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    kind: str,
    task_id: str | None = None,
    worker_name: str | None = None,
    error: str | None = None,
    payload: dict[str, Any] | None = None,
) -> Message:
    ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    cur = conn.execute(
        "INSERT INTO controller_messages"
        " (user_id, kind, task_id, worker_name, error, payload_json, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (
            user_id,
            kind,
            task_id,
            worker_name,
            error,
            json.dumps(payload or {}, sort_keys=True),
            ts,
        ),
    )
    return Message(
        id=int(cur.lastrowid),
        user_id=user_id,
        kind=kind,
        task_id=task_id,
        worker_name=worker_name,
        error=error,
        payload=payload or {},
        created_at=ts,
        read_at=None,
    )


def fetch_unread(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    since_id: int = 0,
    limit: int = 200,
) -> list[Message]:
    rows = conn.execute(
        "SELECT * FROM controller_messages"
        " WHERE user_id=? AND id>? AND read_at IS NULL"
        " ORDER BY id ASC LIMIT ?",
        (user_id, since_id, limit),
    ).fetchall()
    return [_row(r) for r in rows]


def fetch_all(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    since_id: int = 0,
    limit: int = 200,
) -> list[Message]:
    """Like ``fetch_unread`` but ignores read_at — useful for ``--all``."""
    rows = conn.execute(
        "SELECT * FROM controller_messages"
        " WHERE user_id=? AND id>?"
        " ORDER BY id ASC LIMIT ?",
        (user_id, since_id, limit),
    ).fetchall()
    return [_row(r) for r in rows]


def ack(conn: sqlite3.Connection, *, user_id: int, ids: list[int]) -> int:
    """Mark messages as read. Returns number of rows updated. The user_id
    filter is essential: a logged-in user must not be able to ack another
    user's messages."""
    if not ids:
        return 0
    ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    placeholders = ",".join("?" * len(ids))
    cur = conn.execute(
        f"UPDATE controller_messages SET read_at=?"
        f" WHERE user_id=? AND read_at IS NULL AND id IN ({placeholders})",
        (ts, user_id, *ids),
    )
    return cur.rowcount


def lookup_user_id_by_name(conn: sqlite3.Connection, username: str) -> int | None:
    row = conn.execute(
        "SELECT id FROM users WHERE username=? AND revoked_at IS NULL",
        (username,),
    ).fetchone()
    return int(row["id"]) if row else None
