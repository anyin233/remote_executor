"""Per-worker monotonic command sequence number."""

from __future__ import annotations

from pathlib import Path

import pytest

from remote_executor.server import db, tasks_repo
from remote_executor.shared.models import TaskKind, TaskLimits, TaskState


@pytest.fixture
def conn(tmp_path: Path):
    c = db.connect(tmp_path / "re.sqlite")
    db.bootstrap(c)
    yield c
    c.close()


def _insert(conn, *, name: str, payload: str, task_id: str):
    return tasks_repo.insert_task(
        conn,
        task_id=task_id,
        worker_name=name,
        submitter="alice",
        kind=TaskKind.command,
        payload=payload,
        collect=[],
        limits=TaskLimits(),
    )


class TestWorkerSeq:
    def test_starts_at_one(self, conn) -> None:
        t = _insert(conn, name="w1", payload="echo a", task_id="a")
        assert t.worker_seq == 1

    def test_per_worker_independent(self, conn) -> None:
        t1 = _insert(conn, name="w1", payload="x", task_id="a")
        t2 = _insert(conn, name="w2", payload="x", task_id="b")
        assert t1.worker_seq == 1
        assert t2.worker_seq == 1

    def test_strictly_increasing_within_worker(self, conn) -> None:
        seqs = []
        for i in range(5):
            t = _insert(conn, name="w1", payload="x", task_id=f"t{i}")
            seqs.append(t.worker_seq)
        assert seqs == [1, 2, 3, 4, 5]

    def test_seq_does_not_recycle_after_cancel(self, conn) -> None:
        t1 = _insert(conn, name="w1", payload="x", task_id="a")
        # cancel while queued
        tasks_repo.request_cancel(conn, "a")
        t2 = _insert(conn, name="w1", payload="x", task_id="b")
        assert t1.worker_seq == 1
        assert t2.worker_seq == 2  # the cancelled seq is "burned"

    def test_get_task_round_trip_includes_seq(self, conn) -> None:
        t = _insert(conn, name="w1", payload="x", task_id="a")
        assert t.worker_seq == 1
        got = tasks_repo.get_task(conn, "a")
        assert got.worker_seq == 1

    def test_canonical_task_bytes_includes_seq(self, conn) -> None:
        from remote_executor.shared import task_signing

        a = _insert(conn, name="w1", payload="x", task_id="a")
        b = _insert(conn, name="w1", payload="x", task_id="b")
        # same payload but different seq -> different canonical bytes
        ca = task_signing.canonical_task_bytes(a)
        cb = task_signing.canonical_task_bytes(b)
        assert ca != cb
        assert b"\"worker_seq\":1" in ca
        assert b"\"worker_seq\":2" in cb


class TestNextQueuedRespectsSeq:
    def test_next_queued_returns_lowest_seq_first(self, conn) -> None:
        a = _insert(conn, name="w1", payload="first", task_id="a")
        b = _insert(conn, name="w1", payload="second", task_id="b")
        c = _insert(conn, name="w1", payload="third", task_id="c")
        assert (a.worker_seq, b.worker_seq, c.worker_seq) == (1, 2, 3)

        nxt = tasks_repo.next_queued_for_worker(conn, "w1")
        assert nxt.task_id == "a"
        # advance 'a' out of QUEUED
        from datetime import UTC, datetime
        tasks_repo.transition(
            conn, "a", TaskState.RUNNING, started_at=datetime.now(UTC)
        )
        nxt2 = tasks_repo.next_queued_for_worker(conn, "w1")
        assert nxt2.task_id == "b"
