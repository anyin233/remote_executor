"""Integration tests for ``remote_executor.ctl.client.CtlClient``.

These exercise the full HTTP path against the in-process FastAPI app via
``httpx.ASGITransport``, so signature headers are produced and verified
exactly like in production.
"""

from __future__ import annotations

import pyotp
import pytest

from remote_executor.ctl.client import CtlClient, CtlError
from remote_executor.ctl.signer import KeyFileSigner
from remote_executor.shared.models import TaskKind, TaskLimits


@pytest.fixture
def ctl_signer(user):
    """A KeyFileSigner over the test user's existing in-memory key."""
    return KeyFileSigner(private_key=user.signer.priv, pubkey_blob=user.signer.pub_blob)


@pytest.fixture
def ctl(client, ctl_signer, user):
    c = CtlClient("", ctl_signer, http=client)
    resp = c.login(user.name, user.password, pyotp.TOTP(user.totp_secret).now())
    assert resp.session_token
    yield c
    c.close()


def test_login_then_list_workers(ctl) -> None:
    assert ctl.list_workers() == []


def test_submit_get_cancel(ctl, worker_token) -> None:
    name, _ = worker_token
    t = ctl.submit(name, payload="echo hi", collect=[])
    assert t.task_id.startswith("tsk_")
    got = ctl.get_task(t.task_id)
    assert got.task_id == t.task_id
    cancelled = ctl.cancel_task(t.task_id)
    assert cancelled.state.value == "CANCELLED"


def test_login_failure_propagates(client, ctl_signer, user) -> None:
    c = CtlClient("", ctl_signer, http=client)
    with pytest.raises(CtlError):
        c.login(user.name, "wrong-password", pyotp.TOTP(user.totp_secret).now())


def test_signed_request_unauthorized(client, ctl_signer) -> None:
    # Not logged in -> attempt to call list_workers
    c = CtlClient("", ctl_signer, http=client)
    with pytest.raises(CtlError):
        c.list_workers()


def test_full_run_via_runner_and_ctl(
    client, ctl, worker_token, tmp_path, seed_worker_state
) -> None:
    """Submit via ctl, drive the runner, fetch logs + artifacts via ctl."""
    from remote_executor.worker.config import WorkerConfig
    from remote_executor.worker.runner import WorkerRunner
    from tests.unit.test_worker_runner import _ClientAdapter

    name, token = worker_token
    seed_worker_state(tmp_path / "state.json", name=name)
    workdir = tmp_path / "wd"
    workdir.mkdir()
    cfg = WorkerConfig(
        name=name,
        server_url="http://_",
        workdir=workdir,
        state_file=tmp_path / "state.json",
        poll_interval_sec=0.05,
        log_flush_sec=0.1,
        log_flush_bytes=1,
        sigterm_grace_sec=2.0,
    )
    runner = WorkerRunner(cfg, _ClientAdapter(client, token))

    t = ctl.submit(
        name,
        payload="mkdir -p outputs && echo from-ctl > outputs/a.log",
        collect=["outputs/*.log"],
        limits=TaskLimits(max_total_size_bytes=1024, max_files=10),
    )
    runner.tick()
    final = ctl.get_task(t.task_id)
    assert final.state.value == "COMPLETED"
    assert len(final.artifacts) == 1
    blob = ctl.download_artifact(t.task_id, "outputs/a.log")
    assert blob == b"from-ctl\n"


def test_fetch_round_trip(client, ctl, worker_token, tmp_path, seed_worker_state) -> None:
    """ctl fetch returns a task that the worker fulfills."""
    from remote_executor.worker.config import WorkerConfig
    from remote_executor.worker.runner import WorkerRunner
    from tests.unit.test_worker_runner import _ClientAdapter

    name, token = worker_token
    seed_worker_state(tmp_path / "state.json", name=name)
    workdir = tmp_path / "wd"
    workdir.mkdir()
    fetch_root = tmp_path / "fetch_root"
    fetch_root.mkdir()
    (fetch_root / "model.ckpt").write_bytes(b"weights")

    cfg = WorkerConfig(
        name=name,
        server_url="http://_",
        workdir=workdir,
        state_file=tmp_path / "state.json",
        poll_interval_sec=0.05,
        log_flush_sec=0.1,
        log_flush_bytes=1,
        sigterm_grace_sec=2.0,
    )
    runner = WorkerRunner(cfg, _ClientAdapter(client, token))

    t = ctl.fetch(name, path=str(fetch_root), glob="*.ckpt")
    assert t.kind == TaskKind.fetch
    runner.tick()
    final = ctl.get_task(t.task_id)
    assert final.state.value == "COMPLETED"
    assert any(a.path == "model.ckpt" for a in final.artifacts)
    blob = ctl.download_artifact(t.task_id, "model.ckpt")
    assert blob == b"weights"
