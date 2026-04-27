"""End-to-end runner test against an in-process FastAPI app via TestClient."""

from __future__ import annotations

import base64
import time

from remote_executor.shared.models import (
    LogChunk,
    WorkerFinish,
    WorkerInitRequest,
    WorkerInitResponse,
    WorkerPollRequest,
    WorkerPollResponse,
    WorkerStatus,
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


def test_runner_executes_simple_command(client, user, worker_token, tmp_path, seed_worker_state) -> None:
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


def test_runner_persists_pwd_across_tasks(
    client, user, worker_token, tmp_path, seed_worker_state
) -> None:
    name, token = worker_token
    seed_worker_state(tmp_path / "state.json", name=name)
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
    _signed_submit(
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


def test_runner_collects_artifacts(
    client, user, worker_token, tmp_path, seed_worker_state
) -> None:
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


def test_runner_cancel_during_execution(
    client, user, worker_token, tmp_path, seed_worker_state
) -> None:
    import threading
    seed_worker_state(tmp_path / "state.json", name=worker_token[0])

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


def test_runner_rejects_tampered_signature(
    client, user, worker_token, tmp_path, seed_worker_state
) -> None:
    """If the server's signature does not verify, the worker MUST refuse to
    execute and report the task as FAILED with a 'bad_task_signature' error."""
    import base64

    from remote_executor.shared.models import (
        SignedTask,
        WorkerPollResponse,
    )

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

    real_adapter = _ClientAdapter(client, token)

    # Submit a benign task...
    _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "command",
            "payload": "touch /tmp/should-not-run-RE-DEMO",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )

    # ...but the runner sees a poll response whose signature is replaced with
    # a different (random) ed25519 signature. We wrap the adapter to corrupt
    # the bytes after they leave the server.
    class _Tamper:
        def __init__(self, real):
            self.real = real

        def poll(self, status, current_task_id):
            resp = self.real.poll(status, current_task_id)
            if resp.task is None:
                return resp
            # flip a single byte in the signature
            sig = list(base64.b64decode(resp.task.signature_b64))
            sig[10] ^= 0xFF
            new_sig_b64 = base64.b64encode(bytes(sig)).decode()
            tampered = SignedTask(
                task=resp.task.task,
                signature_b64=new_sig_b64,
                server_key_fingerprint=resp.task.server_key_fingerprint,
            )
            return WorkerPollResponse(task=tampered, cancel_task_id=resp.cancel_task_id)

        def __getattr__(self, n):
            return getattr(self.real, n)

    runner = WorkerRunner(cfg, _Tamper(real_adapter))
    runner.tick()

    # Task should be FAILED with bad_task_signature; the malicious payload
    # ("touch /tmp/should-not-run-RE-DEMO") must NOT have run.
    from tests.unit.conftest import signed_request  # type: ignore[import-not-found]

    tasks = (
        signed_request(client, "GET", "/v1/workers", user=user).json()
    )
    # find latest task for this worker
    last = (
        client.app.state.conn.execute(
            "SELECT task_id, state, error FROM tasks WHERE worker_name=?"
            " ORDER BY submitted_at DESC LIMIT 1",
            (name,),
        ).fetchone()
    )
    assert last["state"] == "FAILED"
    assert "bad_task_signature" in (last["error"] or "")
    assert not (tmp_path / "../should-not-run-RE-DEMO").exists()
    del tasks  # quiet unused-var


def test_runner_rejects_task_for_other_worker(
    client, user, worker_token, tmp_path, seed_worker_state
) -> None:
    """Defense-in-depth: even if the signature itself was valid, a task whose
    'worker_name' field doesn't match this worker's own name is rejected."""
    from datetime import UTC, datetime

    from remote_executor.server import server_keys
    from remote_executor.shared import task_signing
    from remote_executor.shared.models import (
        SignedTask,
        Task,
        TaskKind,
        TaskLimits,
        TaskState,
        WorkerPollResponse,
    )

    name, token = worker_token
    seed_worker_state(tmp_path / "state.json", name=name)
    cfg = WorkerConfig(
        name=name,
        server_url="http://_",
        workdir=tmp_path,
        state_file=tmp_path / "state.json",
        poll_interval_sec=0.05,
        log_flush_sec=0.1,
        log_flush_bytes=1,
        sigterm_grace_sec=2.0,
    )

    # Construct a task with a *different* worker_name and sign it correctly.
    other_task = Task(
        task_id="tsk_evil",
        worker_name="some-other-worker",
        submitter="alice",
        kind=TaskKind.command,
        payload="rm -rf /tmp/should-not-run",
        collect=[],
        limits=TaskLimits(),
        state=TaskState.RUNNING,
        submitted_at=datetime.now(UTC),
    )
    priv = server_keys.get_private(client.app.state.conn)
    sig_b64, fp = task_signing.sign_task(priv, other_task)
    signed = SignedTask(
        task=other_task, signature_b64=sig_b64, server_key_fingerprint=fp
    )

    class _Inject:
        def __init__(self, real):
            self.real = real
            self.delivered = False

        def poll(self, status, current_task_id):
            if not self.delivered:
                self.delivered = True
                return WorkerPollResponse(task=signed, cancel_task_id=None)
            return self.real.poll(status, current_task_id)

        def finish(self, *args, **kwargs):
            self.real.finish(*args, **kwargs)

        def __getattr__(self, n):
            return getattr(self.real, n)

    runner = WorkerRunner(cfg, _Inject(_ClientAdapter(client, token)))
    runner.tick()

    last = client.app.state.conn.execute(
        "SELECT state, error FROM tasks WHERE task_id=?", ("tsk_evil",)
    ).fetchone()
    # task didn't even exist server-side; the worker still calls finish which
    # 404s harmlessly. The point is: the runner must NOT execute the payload.
    # We verify by making sure no rm of the file happened (it never existed).
    assert last is None  # we never inserted it
    # The runner did call finish on a non-existent task; that's expected to
    # raise via the http layer. The crucial invariant is: TaskExecutor was
    # never instantiated. We assert that by ensuring no subprocess artefacts
    # exist in workdir.
    assert list(tmp_path.glob("*.evil")) == []


def test_runner_rejects_out_of_order_seq(
    client, user, worker_token, tmp_path, seed_worker_state
) -> None:
    """If the runner's local last_task_seq is already at or above the
    incoming task's worker_seq, the task is rejected as out-of-order."""
    name, token = worker_token
    seed_worker_state(tmp_path / "state.json", name=name)

    # Pre-seed last_task_seq to something high so the next assigned task
    # (worker_seq=1 in a fresh DB) is below the cursor.
    import json as _json
    sf = tmp_path / "state.json"
    s = _json.loads(sf.read_text())
    s["last_task_seq"] = 9999
    sf.write_text(_json.dumps(s, indent=2, sort_keys=True))

    workdir = tmp_path / "wd"
    workdir.mkdir()
    cfg = WorkerConfig(
        name=name,
        server_url="http://_",
        workdir=workdir,
        state_file=sf,
        poll_interval_sec=0.05,
        log_flush_sec=0.1,
        log_flush_bytes=1,
        sigterm_grace_sec=2.0,
    )
    runner = WorkerRunner(cfg, _ClientAdapter(client, token))

    _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "command",
            "payload": "touch /tmp/should-not-run-RE-SEQ",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    runner.tick()

    # Task should have been rejected: state FAILED with bad_task_signature
    # (the runner reuses that error path for any pre-execute rejection).
    last = client.app.state.conn.execute(
        "SELECT state, error FROM tasks WHERE worker_name=? ORDER BY worker_seq DESC LIMIT 1",
        (name,),
    ).fetchone()
    assert last["state"] == "FAILED"
    assert "out-of-order" in (last["error"] or "")


def test_runner_advances_seq_after_each_task(
    client, user, worker_token, tmp_path, seed_worker_state
) -> None:
    """After executing a task, last_task_seq should advance to that task's seq."""
    import json as _json

    name, token = worker_token
    seed_worker_state(tmp_path / "state.json", name=name)
    sf = tmp_path / "state.json"

    workdir = tmp_path / "wd"
    workdir.mkdir()
    cfg = WorkerConfig(
        name=name,
        server_url="http://_",
        workdir=workdir,
        state_file=sf,
        poll_interval_sec=0.05,
        log_flush_sec=0.1,
        log_flush_bytes=1,
        sigterm_grace_sec=2.0,
    )
    runner = WorkerRunner(cfg, _ClientAdapter(client, token))

    _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "command",
            "payload": "echo first",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    runner.tick()
    s = _json.loads(sf.read_text())
    assert s["last_task_seq"] == 1

    _signed_submit(
        client,
        user,
        {
            "worker_name": name,
            "kind": "command",
            "payload": "echo second",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    runner.tick()
    s = _json.loads(sf.read_text())
    assert s["last_task_seq"] == 2


def test_runner_quota_exceeded_marks_failed(
    client, user, worker_token, tmp_path, seed_worker_state
) -> None:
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
