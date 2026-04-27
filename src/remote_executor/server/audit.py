"""Audit log helpers. Append-only by design (no UPDATE/DELETE)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any


def log(
    conn: sqlite3.Connection,
    *,
    actor: str | None,
    action: str,
    target: str | None = None,
    key_fingerprint: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, target, key_fingerprint, metadata_json)"
        " VALUES (?,?,?,?,?,?)",
        (ts, actor, action, target, key_fingerprint, json.dumps(metadata or {})),
    )


def tail(conn: sqlite3.Connection, n: int = 50) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT ts, actor, action, target, key_fingerprint, metadata_json"
        " FROM audit_log ORDER BY id DESC LIMIT ?",
        (n,),
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "ts": r["ts"],
                "actor": r["actor"],
                "action": r["action"],
                "target": r["target"],
                "key_fingerprint": r["key_fingerprint"],
                "metadata": json.loads(r["metadata_json"] or "{}"),
            }
        )
    return out
