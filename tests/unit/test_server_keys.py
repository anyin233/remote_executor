"""Server task-signing key persistence tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from remote_executor.server import db, server_keys
from remote_executor.shared import task_signing


@pytest.fixture
def conn(tmp_path: Path):
    c = db.connect(tmp_path / "re.sqlite")
    db.bootstrap(c)
    yield c
    c.close()


def test_ensure_creates_then_idempotent(conn) -> None:
    fp1 = server_keys.ensure(conn)
    fp2 = server_keys.ensure(conn)
    assert fp1 == fp2
    assert fp1.startswith("SHA256:")


def test_get_private_and_public(conn) -> None:
    server_keys.ensure(conn)
    priv = server_keys.get_private(conn)
    pub_blob = server_keys.get_public_blob(conn)
    # public blob must match the private key's derived public part
    assert task_signing.public_blob(priv) == pub_blob


def test_round_trip_signature(conn) -> None:
    """A signature made with the persisted private key verifies against the
    persisted public blob — bytes path matches in-memory path."""
    from datetime import UTC, datetime

    from remote_executor.shared.models import Task, TaskKind, TaskLimits, TaskState

    server_keys.ensure(conn)
    priv = server_keys.get_private(conn)
    pub_blob = server_keys.get_public_blob(conn)

    t = Task(
        task_id="t",
        worker_name="w",
        submitter="u",
        kind=TaskKind.command,
        payload="echo",
        collect=[],
        limits=TaskLimits(),
        state=TaskState.QUEUED,
        submitted_at=datetime(2026, 4, 27, tzinfo=UTC),
    )
    sig_b64, fp = task_signing.sign_task(priv, t)
    task_signing.verify_task(t, signature_b64=sig_b64, server_pubkey_blob=pub_blob)
    assert fp == server_keys.fingerprint(conn)
