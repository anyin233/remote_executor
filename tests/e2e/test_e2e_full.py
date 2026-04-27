"""End-to-end test: real uvicorn + real worker subprocess + ctl client.

This test exercises the same code paths used in production:

1. Start a uvicorn server in a background thread.
2. Use server.users_repo / server.workers_repo to create a user with a
   pubkey and to mint a worker register code.
3. Spawn ``remote-executor worker init`` and ``remote-executor worker run``
   as subprocesses against the live server.
4. Drive a CtlClient over real HTTP/loopback to submit, tail, pull and
   cancel.
"""

from __future__ import annotations

import base64
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pyotp
import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_executor.ctl.client import CtlClient
from remote_executor.ctl.signer import KeyFileSigner
from remote_executor.server import db, users_repo, workers_repo
from remote_executor.server.app import create_app
from remote_executor.server.settings import Settings
from remote_executor.shared.models import TaskKind, TaskLimits


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def e2e(tmp_path: Path):
    data_dir = tmp_path / "server-data"
    port = _free_port()
    settings = Settings(
        data_dir=data_dir,
        bind_host="127.0.0.1",
        bind_port=port,
        public_url=f"http://127.0.0.1:{port}",
        log_long_poll_sec=0.5,
        log_long_poll_step_sec=0.05,
    )
    app = create_app(settings)

    # ---- create alice + pubkey + worker register code via direct DB ops
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path = tmp_path / "id_ed25519"
    key_path.write_bytes(pem)
    key_path.chmod(0o600)

    pub_blob = base64.b64decode(
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        )
        .decode()
        .split()[1]
    )

    # The app already opened a connection in create_app(); use it.
    conn = app.state.conn
    uid, totp_secret, _codes = users_repo.create_user(
        conn, username="alice", password="hunter2"
    )
    fp = users_repo.add_pubkey(conn, user_id=uid, pubkey_blob=pub_blob, label="laptop")
    register_code = workers_repo.create_or_replace_register_code(
        conn, "lab-w1", ttl_sec=600
    )

    # ---- start uvicorn in a background thread
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off")
    server = uvicorn.Server(config)
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()
    # wait for port to accept
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                break
        except OSError:
            time.sleep(0.05)
    else:
        raise RuntimeError("uvicorn never came up")

    base_url = f"http://127.0.0.1:{port}"

    state_file = tmp_path / "worker-state.json"
    workdir = tmp_path / "wd"
    workdir.mkdir()

    yield {
        "base_url": base_url,
        "totp_secret": totp_secret,
        "fingerprint": fp,
        "register_code": register_code,
        "key_path": key_path,
        "priv": priv,
        "pub_blob": pub_blob,
        "state_file": state_file,
        "workdir": workdir,
        "settings": settings,
    }

    server.should_exit = True
    server_thread.join(timeout=5)
    try:
        conn.close()
    except Exception:
        pass


def _spawn_worker_run(env: dict) -> subprocess.Popen:
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "remote_executor.cli",
            "worker",
            "run",
            "--name",
            "lab-w1",
            "--state-file",
            str(env["state_file"]),
            "--workdir",
            str(env["workdir"]),
            "--server",
            env["base_url"],
            "--poll-interval",
            "0.2",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )


def _ctl(env: dict) -> CtlClient:
    signer = KeyFileSigner.from_openssh_file(env["key_path"])
    cli = CtlClient(env["base_url"], signer)
    cli.login("alice", "hunter2", pyotp.TOTP(env["totp_secret"]).now())
    return cli


def _wait_for_state(cli: CtlClient, task_id: str, target: set[str], timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        t = cli.get_task(task_id)
        last = t
        if t.state.value in target:
            return t
        time.sleep(0.2)
    raise AssertionError(f"task {task_id} never reached {target}; last={last}")


@pytest.mark.timeout(120)
def test_e2e_submit_log_artifact(e2e) -> None:
    # Init worker via subprocess CLI
    proc_init = subprocess.run(
        [
            sys.executable,
            "-m",
            "remote_executor.cli",
            "worker",
            "init",
            "--server",
            e2e["base_url"],
            "--code",
            e2e["register_code"],
            "--name",
            "lab-w1",
            "--workdir",
            str(e2e["workdir"]),
            "--state-file",
            str(e2e["state_file"]),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert "registered" in proc_init.stdout

    runner_proc = _spawn_worker_run(e2e)
    try:
        cli = _ctl(e2e)

        # 1. Submit a task that writes an artifact
        t = cli.submit(
            "lab-w1",
            kind=TaskKind.script,
            payload="mkdir -p outputs && echo hello-e2e > outputs/a.log && echo done",
            collect=["outputs/*.log"],
            limits=TaskLimits(max_total_size_bytes=1_000_000, max_files=10),
        )
        final = _wait_for_state(cli, t.task_id, {"COMPLETED", "FAILED"}, timeout=30)
        assert final.state.value == "COMPLETED", final
        assert final.exit_code == 0
        assert any(a.path == "outputs/a.log" for a in final.artifacts)

        # 2. Pull the artifact
        blob = cli.download_artifact(t.task_id, "outputs/a.log")
        assert blob == b"hello-e2e\n"

        # 3. Tail stdout (should already have data)
        log_resp = cli.tail_log(t.task_id, since_seq=0, stream="stdout")
        assert b"done" in base64.b64decode(log_resp["data_b64"])

        # 4. pwd persistence: cd-then-pwd across two tasks
        t1 = cli.submit("lab-w1", payload="cd outputs", kind=TaskKind.script, collect=[])
        _wait_for_state(cli, t1.task_id, {"COMPLETED"}, timeout=30)
        t2 = cli.submit("lab-w1", payload="pwd", kind=TaskKind.command, collect=[])
        final2 = _wait_for_state(cli, t2.task_id, {"COMPLETED"}, timeout=30)
        assert final2.final_pwd == str(e2e["workdir"] / "outputs")

        cli.close()
    finally:
        os.killpg(os.getpgid(runner_proc.pid), 15)
        try:
            runner_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(runner_proc.pid), 9)
            runner_proc.wait(timeout=2)


@pytest.mark.timeout(120)
def test_e2e_cancel_long_task(e2e) -> None:
    subprocess.run(
        [
            sys.executable,
            "-m",
            "remote_executor.cli",
            "worker",
            "init",
            "--server",
            e2e["base_url"],
            "--code",
            e2e["register_code"],
            "--name",
            "lab-w1",
            "--workdir",
            str(e2e["workdir"]),
            "--state-file",
            str(e2e["state_file"]),
        ],
        check=True,
        capture_output=True,
        timeout=20,
    )
    runner_proc = _spawn_worker_run(e2e)
    try:
        cli = _ctl(e2e)
        t = cli.submit(
            "lab-w1",
            kind=TaskKind.command,
            payload="sleep 30",
            collect=[],
            limits=TaskLimits(max_total_size_bytes=1024, max_files=10),
        )
        # let the worker pick it up
        for _ in range(30):
            tt = cli.get_task(t.task_id)
            if tt.state.value == "RUNNING":
                break
            time.sleep(0.2)
        cli.cancel_task(t.task_id)
        final = _wait_for_state(cli, t.task_id, {"CANCELLED", "FAILED"}, timeout=15)
        assert final.state.value == "CANCELLED", final
        cli.close()
    finally:
        os.killpg(os.getpgid(runner_proc.pid), 15)
        try:
            runner_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(runner_proc.pid), 9)


@pytest.mark.timeout(60)
def test_e2e_signature_replay_rejected(e2e) -> None:
    """A request signed with the right key but replayed must be rejected."""
    import secrets

    from remote_executor.shared import constants, signing

    cli = _ctl(e2e)

    # craft a request
    method = "GET"
    path = "/v1/workers"
    ts = int(time.time())
    nonce = secrets.token_urlsafe(16)
    canonical = signing.canonical_string(method, path, ts, nonce, b"")
    raw = e2e["priv"].sign(canonical)
    sig_wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
    headers = {
        "Authorization": f"Bearer {cli.session_token}",
        constants.HDR_TIMESTAMP: str(ts),
        constants.HDR_NONCE: nonce,
        constants.HDR_KEY_FP: signing.fingerprint_pubkey_blob(e2e["pub_blob"]),
        constants.HDR_SIG: base64.b64encode(sig_wire).decode(),
    }

    import httpx

    with httpx.Client(timeout=5.0) as h:
        r1 = h.get(e2e["base_url"] + path, headers=headers)
        assert r1.status_code == 200
        r2 = h.get(e2e["base_url"] + path, headers=headers)
        assert r2.status_code == 401  # nonce reused
    cli.close()
