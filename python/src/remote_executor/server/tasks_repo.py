"""Task repository: ID generation, CRUD, and the §4.2 state machine.

We keep raw SQL here so the storage layer is explicit and reviewable. Each
function takes a ``conn`` and is responsible for a single transition or query.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import UTC, datetime

from ..shared.models import Artifact, Task, TaskKind, TaskLimits, TaskState

_VALID_TRANSITIONS: dict[TaskState, set[TaskState]] = {
    TaskState.QUEUED: {TaskState.RUNNING, TaskState.CANCELLING, TaskState.CANCELLED},
    TaskState.RUNNING: {
        TaskState.COMPLETED,
        TaskState.FAILED,
        TaskState.TIMEOUT,
        TaskState.CANCELLING,
    },
    TaskState.CANCELLING: {TaskState.CANCELLED, TaskState.FAILED, TaskState.COMPLETED},
    # terminals
    TaskState.COMPLETED: set(),
    TaskState.FAILED: set(),
    TaskState.TIMEOUT: set(),
    TaskState.CANCELLED: set(),
}


def is_terminal(s: TaskState) -> bool:
    return not _VALID_TRANSITIONS[s]


def can_transition(src: TaskState, dst: TaskState) -> bool:
    return dst in _VALID_TRANSITIONS[src]


def new_task_id() -> str:
    return "tsk_" + secrets.token_urlsafe(16)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _from_iso(s: str) -> datetime:
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s)


def _row_to_task(conn: sqlite3.Connection, r: sqlite3.Row) -> Task:
    arts: list[Artifact] = []
    for ar in conn.execute(
        "SELECT path, size, sha256 FROM artifacts WHERE task_id=? ORDER BY id ASC",
        (r["task_id"],),
    ):
        arts.append(Artifact(path=ar["path"], size=ar["size"], sha256=ar["sha256"]))
    return Task(
        task_id=r["task_id"],
        worker_name=r["worker_name"],
        submitter=r["submitter"],
        kind=TaskKind(r["kind"]),
        payload=r["payload"],
        collect=json.loads(r["collect_json"]),
        limits=TaskLimits.model_validate(json.loads(r["limits_json"])),
        state=TaskState(r["state"]),
        submitted_at=_from_iso(r["submitted_at"]),
        started_at=_from_iso(r["started_at"]) if r["started_at"] else None,
        finished_at=_from_iso(r["finished_at"]) if r["finished_at"] else None,
        exit_code=r["exit_code"],
        final_pwd=r["final_pwd"],
        artifacts=arts,
        error=r["error"],
        fetch_path=r["fetch_path"],
        worker_seq=r["worker_seq"],
    )


def _next_worker_seq(conn: sqlite3.Connection, worker_name: str) -> int:
    """Return the next monotonic command id for ``worker_name`` (1-based)."""
    row = conn.execute(
        "SELECT COALESCE(MAX(worker_seq), 0) AS m FROM tasks WHERE worker_name=?",
        (worker_name,),
    ).fetchone()
    return int(row["m"]) + 1


def insert_task(
    conn: sqlite3.Connection,
    *,
    task_id: str,
    worker_name: str,
    submitter: str,
    kind: TaskKind,
    payload: str,
    collect: list[str],
    limits: TaskLimits,
    fetch_path: str | None = None,
) -> Task:
    submitted_at = datetime.now(UTC)
    seq = _next_worker_seq(conn, worker_name)
    conn.execute(
        "INSERT INTO tasks"
        " (task_id, worker_name, submitter, kind, payload, collect_json, limits_json,"
        "  state, submitted_at, fetch_path, last_access_at, worker_seq)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            task_id,
            worker_name,
            submitter,
            kind.value,
            payload,
            json.dumps(collect),
            limits.model_dump_json(),
            TaskState.QUEUED.value,
            _iso(submitted_at),
            fetch_path,
            _iso(submitted_at),
            seq,
        ),
    )
    return get_task(conn, task_id)  # type: ignore[return-value]


def get_task(conn: sqlite3.Connection, task_id: str) -> Task | None:
    r = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if r is None:
        return None
    return _row_to_task(conn, r)


def next_queued_for_worker(conn: sqlite3.Connection, worker_name: str) -> Task | None:
    """FIFO peek: lowest worker_seq among QUEUED tasks for this worker."""
    r = conn.execute(
        "SELECT * FROM tasks WHERE worker_name=? AND state=? ORDER BY worker_seq ASC LIMIT 1",
        (worker_name, TaskState.QUEUED.value),
    ).fetchone()
    if r is None:
        return None
    return _row_to_task(conn, r)


def get_running_for_worker(conn: sqlite3.Connection, worker_name: str) -> Task | None:
    r = conn.execute(
        "SELECT * FROM tasks WHERE worker_name=? AND state IN (?,?) LIMIT 1",
        (worker_name, TaskState.RUNNING.value, TaskState.CANCELLING.value),
    ).fetchone()
    if r is None:
        return None
    return _row_to_task(conn, r)


def transition(
    conn: sqlite3.Connection,
    task_id: str,
    new_state: TaskState,
    *,
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    exit_code: int | None = None,
    final_pwd: str | None = None,
    error: str | None = None,
) -> Task:
    cur = get_task(conn, task_id)
    if cur is None:
        raise KeyError(task_id)
    if not can_transition(cur.state, new_state):
        raise ValueError(f"cannot transition {cur.state.value} -> {new_state.value}")
    fields: list[str] = ["state=?"]
    params: list[object] = [new_state.value]
    if started_at is not None:
        fields.append("started_at=?")
        params.append(_iso(started_at))
    if finished_at is not None:
        fields.append("finished_at=?")
        params.append(_iso(finished_at))
    if exit_code is not None:
        fields.append("exit_code=?")
        params.append(exit_code)
    if final_pwd is not None:
        fields.append("final_pwd=?")
        params.append(final_pwd)
    if error is not None:
        fields.append("error=?")
        params.append(error)
    fields.append("last_access_at=?")
    params.append(_iso(datetime.now(UTC)))
    params.append(task_id)
    conn.execute(f"UPDATE tasks SET {', '.join(fields)} WHERE task_id=?", params)
    return get_task(conn, task_id)  # type: ignore[return-value]


def request_cancel(conn: sqlite3.Connection, task_id: str) -> Task:
    cur = get_task(conn, task_id)
    if cur is None:
        raise KeyError(task_id)
    if is_terminal(cur.state):
        return cur
    conn.execute("UPDATE tasks SET cancel_requested=1 WHERE task_id=?", (task_id,))
    if cur.state == TaskState.QUEUED:
        return transition(conn, task_id, TaskState.CANCELLED, finished_at=datetime.now(UTC), error="cancelled_before_start")
    if cur.state == TaskState.RUNNING:
        return transition(conn, task_id, TaskState.CANCELLING)
    return cur


def consume_cancel_signal(conn: sqlite3.Connection, task_id: str) -> bool:
    """Return True iff a cancel was requested for this task."""
    r = conn.execute(
        "SELECT cancel_requested FROM tasks WHERE task_id=?", (task_id,)
    ).fetchone()
    if r is None:
        return False
    return bool(r["cancel_requested"])


def add_artifact(conn: sqlite3.Connection, task_id: str, art: Artifact, blob_path: str) -> None:
    conn.execute(
        "INSERT INTO artifacts (task_id, path, size, sha256, blob_path) VALUES (?,?,?,?,?)",
        (task_id, art.path, art.size, art.sha256, blob_path),
    )


def list_tasks_for_worker(conn: sqlite3.Connection, worker_name: str) -> list[Task]:
    rows = conn.execute(
        "SELECT * FROM tasks WHERE worker_name=? ORDER BY submitted_at DESC LIMIT 50",
        (worker_name,),
    ).fetchall()
    return [_row_to_task(conn, r) for r in rows]


def touch_access(conn: sqlite3.Connection, task_id: str) -> None:
    conn.execute(
        "UPDATE tasks SET last_access_at=? WHERE task_id=?",
        (_iso(datetime.now(UTC)), task_id),
    )
