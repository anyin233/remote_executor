"""Tests for the task repository and state machine."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from remote_executor.server import db, tasks_repo
from remote_executor.shared.models import Artifact, TaskKind, TaskLimits, TaskState


@pytest.fixture
def conn(tmp_path: Path):
    c = db.connect(tmp_path / "re.sqlite")
    db.bootstrap(c)
    yield c
    c.close()


class TestStateMachine:
    def test_legal_transitions(self) -> None:
        assert tasks_repo.can_transition(TaskState.QUEUED, TaskState.RUNNING)
        assert tasks_repo.can_transition(TaskState.RUNNING, TaskState.COMPLETED)
        assert tasks_repo.can_transition(TaskState.RUNNING, TaskState.FAILED)
        assert tasks_repo.can_transition(TaskState.RUNNING, TaskState.TIMEOUT)
        assert tasks_repo.can_transition(TaskState.RUNNING, TaskState.CANCELLING)
        assert tasks_repo.can_transition(TaskState.CANCELLING, TaskState.CANCELLED)

    def test_illegal_transitions(self) -> None:
        assert not tasks_repo.can_transition(TaskState.COMPLETED, TaskState.RUNNING)
        assert not tasks_repo.can_transition(TaskState.QUEUED, TaskState.COMPLETED)
        assert not tasks_repo.can_transition(TaskState.CANCELLED, TaskState.RUNNING)

    def test_terminals(self) -> None:
        for s in (TaskState.COMPLETED, TaskState.FAILED, TaskState.TIMEOUT, TaskState.CANCELLED):
            assert tasks_repo.is_terminal(s)
        for s in (TaskState.QUEUED, TaskState.RUNNING, TaskState.CANCELLING):
            assert not tasks_repo.is_terminal(s)


class TestRepoCRUD:
    def test_insert_and_get(self, conn) -> None:
        tid = tasks_repo.new_task_id()
        t = tasks_repo.insert_task(
            conn,
            task_id=tid,
            worker_name="w1",
            submitter="alice",
            kind=TaskKind.command,
            payload="echo hi",
            collect=["outputs/*.log"],
            limits=TaskLimits(),
        )
        assert t.state == TaskState.QUEUED
        assert t.collect == ["outputs/*.log"]
        # round-trip via get_task
        got = tasks_repo.get_task(conn, tid)
        assert got == t

    def test_next_queued_for_worker(self, conn) -> None:
        a = tasks_repo.insert_task(
            conn,
            task_id="a",
            worker_name="w1",
            submitter="u",
            kind=TaskKind.command,
            payload="x",
            collect=[],
            limits=TaskLimits(),
        )
        # different worker
        tasks_repo.insert_task(
            conn,
            task_id="b",
            worker_name="w2",
            submitter="u",
            kind=TaskKind.command,
            payload="x",
            collect=[],
            limits=TaskLimits(),
        )
        assert tasks_repo.next_queued_for_worker(conn, "w1").task_id == a.task_id
        # advance state
        tasks_repo.transition(conn, "a", TaskState.RUNNING, started_at=datetime.now(timezone.utc))
        assert tasks_repo.next_queued_for_worker(conn, "w1") is None

    def test_transition_invalid_raises(self, conn) -> None:
        tasks_repo.insert_task(
            conn,
            task_id="x",
            worker_name="w",
            submitter="u",
            kind=TaskKind.command,
            payload="x",
            collect=[],
            limits=TaskLimits(),
        )
        with pytest.raises(ValueError):
            tasks_repo.transition(conn, "x", TaskState.COMPLETED)

    def test_request_cancel_queued_short_circuits(self, conn) -> None:
        tasks_repo.insert_task(
            conn,
            task_id="x",
            worker_name="w",
            submitter="u",
            kind=TaskKind.command,
            payload="x",
            collect=[],
            limits=TaskLimits(),
        )
        t = tasks_repo.request_cancel(conn, "x")
        assert t.state == TaskState.CANCELLED

    def test_request_cancel_running_goes_cancelling(self, conn) -> None:
        tasks_repo.insert_task(
            conn,
            task_id="x",
            worker_name="w",
            submitter="u",
            kind=TaskKind.command,
            payload="x",
            collect=[],
            limits=TaskLimits(),
        )
        tasks_repo.transition(conn, "x", TaskState.RUNNING, started_at=datetime.now(timezone.utc))
        t = tasks_repo.request_cancel(conn, "x")
        assert t.state == TaskState.CANCELLING
        assert tasks_repo.consume_cancel_signal(conn, "x") is True

    def test_add_artifact(self, conn) -> None:
        tasks_repo.insert_task(
            conn,
            task_id="t",
            worker_name="w",
            submitter="u",
            kind=TaskKind.command,
            payload="x",
            collect=[],
            limits=TaskLimits(),
        )
        a = Artifact(path="outputs/a.log", size=10, sha256="ab" * 32)
        tasks_repo.add_artifact(conn, "t", a, "blobs/t/artifacts/outputs/a.log")
        got = tasks_repo.get_task(conn, "t")
        assert got.artifacts == [a]
