"""End-to-end runner test against an in-process FastAPI app via TestClient."""

from __future__ import annotations

import base64
import time
from pathlib import Path

import pytest

from remote_executor.shared.models import (
    Artifact,
    LogStream,
    WorkerInitRequest,
    WorkerInitResponse,
    WorkerPollRequest,
    WorkerPollResponse,
    WorkerStatus,
    WorkerFinish,
    LogChunk,
)
from remote_executor.worker.config import WorkerConfig
from remote_executor.worker.runner import WorkerRunner


class _ClientAdapter:
    """Adapts the FastAPI TestClient to the WorkerClient protocol."""

    def __init__(self, client, token: str):
        self._client = client
        self._token = token

    def _hdr(self):
        return {"Authorization": f"Bearer {self._token}"}

    def init(self, *, name: str, register_code: str) -> WorkerInitResponse:
        r = self._client.post(
            "/v1/worker/init",
            json=WorkerInitRequest(name=name, register_code=register_code).model_dump(),
        )
        r.raise_for_status()
        return WorkerInitResponse.model_validate(r.json())

    def poll(self, status: WorkerStatus, current_task_id):
        r = self._client.post(
            "/v1/worker/poll",
            headers=self._hdr(),
            json=WorkerPollRequest(status=status, current_task_id=current_task_id).model_dump(),
        )
        r.raise_for_status()
        return WorkerPollResponse.model_validate(r.json())

    def log(self, task_id, seq, stream, data):
        r = self._client.post(
            "/v1/worker/log",
            headers=self._hdr(),
            json=LogChunk(
                task_id=task_id,
                seq=seq,
                stream=stream,
                data_b64=base64.b64encode(data).decode(),
            ).model_dump(),
        )
        r.raise_for_status()

    def upload_blob(self, task_id, rel_path, data, sha256):
        files = {"file": (rel_path.split("/")[-1] or "blob", data, "application/octet-stream")}
        r = self._client.post(
            "/v1/worker/blob",
            headers=self._hdr(),
            data={"task_id": task_id, "path": rel_path, "sha256": sha256},
            files=files,
        )
        r.raise_for_status()

    def finish(self, task_id, *, exit_code, final_pwd, artifacts, error):
        body = WorkerFinish(
            task_id=task_id,
            exit_code=exit_code,
            final_pwd=final_pwd,
            artifacts=artifacts,
            error=error,
        )
        r = self._client.post(
            "/v1/worker/finish", headers=self._hdr(), json=body.model_dump()
        )
        r.raise_for_status()


def _signed_submit(client, user, body):
    from tests.unit.conftest import signed_request  # type: ignore[import-not-found]

    return signed_request(client, "POST", "/v1/tasks", user=user, body=body)


def test_runner_executes_simple_command(client, user, worker_token, tmp_path) -> None:
    name, token = worker_token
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

    r = _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "command",
            "payload": "echo hello-from-task",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]
    runner.tick()

    # task should be COMPLETED
    from tests.unit.conftest import signed_request  # type: ignore[import-not-found]

    r = signed_request(client, "GET", f"/v1/tasks/{tid}", user=user)
    j = r.json()
    assert j["state"] == "COMPLETED", j
    assert j["exit_code"] == 0
    # final pwd recorded
    assert j["final_pwd"] == str(workdir)

    # logs should contain stdout
    r = signed_request(
        client, "GET", f"/v1/tasks/{tid}/log?since_seq=0&stream=stdout", user=user
    )
    out = base64.b64decode(r.json()["data_b64"])
    assert b"hello-from-task" in out
    assert b"__RE_PWD__" not in out  # marker stripped


def test_runner_persists_pwd_across_tasks(client, user, worker_token, tmp_path) -> None:
    name, token = worker_token
    workdir = tmp_path / "wd"
    workdir.mkdir()
    sub = workdir / "sub"
    sub.mkdir()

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

    # Task 1: cd sub
    r = _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "script",
            "payload": "cd sub",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    runner.tick()

    # Task 2: pwd should be sub
    r2 = _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "command",
            "payload": "pwd",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid2 = r2.json()["task_id"]
    runner.tick()

    from tests.unit.conftest import signed_request  # type: ignore[import-not-found]

    j = signed_request(client, "GET", f"/v1/tasks/{tid2}", user=user).json()
    assert j["final_pwd"] == str(sub)
    out = base64.b64decode(
        signed_request(
            client, "GET", f"/v1/tasks/{tid2}/log?since_seq=0&stream=stdout", user=user
        ).json()["data_b64"]
    )
    assert str(sub).encode() in out


def test_runner_collects_artifacts(client, user, worker_token, tmp_path) -> None:
    name, token = worker_token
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

    r = _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "script",
            "payload": "mkdir -p outputs && echo result > outputs/a.log",
            "collect": ["outputs/*.log"],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]
    runner.tick()
    from tests.unit.conftest import signed_request  # type: ignore[import-not-found]

    j = signed_request(client, "GET", f"/v1/tasks/{tid}", user=user).json()
    assert j["state"] == "COMPLETED"
    assert len(j["artifacts"]) == 1
    assert j["artifacts"][0]["path"] == "outputs/a.log"

    # download
    r = signed_request(
        client, "GET", f"/v1/tasks/{tid}/artifacts/outputs/a.log", user=user
    )
    assert b"result" in r.content


def test_runner_cancel_during_execution(client, user, worker_token, tmp_path) -> None:
    import threading
    from tests.unit.conftest import signed_request  # type: ignore[import-not-found]

    name, token = worker_token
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
        sigterm_grace_sec=1.0,
    )
    runner = WorkerRunner(cfg, _ClientAdapter(client, token))

    r = _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "command",
            "payload": "echo started; sleep 30",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]

    # Trigger cancel after a short delay so the worker sees it on its next poll.
    def _cancel_later():
        time.sleep(0.3)
        signed_request(client, "POST", f"/v1/tasks/{tid}/cancel", user=user, body={})

    th = threading.Thread(target=_cancel_later, daemon=True)
    th.start()

    runner.tick()
    th.join(timeout=5)

    j = signed_request(client, "GET", f"/v1/tasks/{tid}", user=user).json()
    assert j["state"] == "CANCELLED", j


def test_runner_quota_exceeded_marks_failed(client, user, worker_token, tmp_path) -> None:
    name, token = worker_token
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

    r = _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "script",
            "payload": "for i in $(seq 1 5); do echo data > a$i.log; done",
            "collect": ["*.log"],
            "limits": {"max_total_size_bytes": 1_000_000, "max_files": 2},
        },
    )
    tid = r.json()["task_id"]
    runner.tick()
    from tests.unit.conftest import signed_request  # type: ignore[import-not-found]

    j = signed_request(client, "GET", f"/v1/tasks/{tid}", user=user).json()
    assert j["state"] == "FAILED"
    assert "quota" in (j["error"] or "")
    assert j["artifacts"] == []
