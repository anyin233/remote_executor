"""Task & worker_api integration tests via TestClient."""

from __future__ import annotations

import base64
import hashlib
import io

from tests.unit.conftest import signed_request  # type: ignore[import-not-found]


def test_submit_to_unknown_worker_404(client, user) -> None:
    r = signed_request(
        client,
        "POST",
        "/v1/tasks",
        user=user,
        body={
            "worker_name": "nope",
            "kind": "command",
            "payload": "echo hi",
            "collect": [],
            "limits": {
                "max_total_size_bytes": 1024,
                "max_files": 10,
            },
        },
    )
    assert r.status_code == 404


def test_submit_then_get(client, user, worker_token) -> None:
    name, _ = worker_token
    r = signed_request(
        client,
        "POST",
        "/v1/tasks",
        user=user,
        body={
            "worker_name": name,
            "kind": "command",
            "payload": "echo hi",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    assert r.status_code == 200, r.text
    tid = r.json()["task_id"]
    assert tid.startswith("tsk_")

    r2 = signed_request(client, "GET", f"/v1/tasks/{tid}", user=user)
    assert r2.status_code == 200
    assert r2.json()["state"] == "QUEUED"


def test_cancel_queued(client, user, worker_token) -> None:
    name, _ = worker_token
    r = signed_request(
        client,
        "POST",
        "/v1/tasks",
        user=user,
        body={
            "worker_name": name,
            "kind": "command",
            "payload": "x",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]
    rc = signed_request(client, "POST", f"/v1/tasks/{tid}/cancel", user=user, body={})
    assert rc.status_code == 200
    assert rc.json()["state"] == "CANCELLED"


def test_full_worker_lifecycle(client, user, worker_token) -> None:
    name, token = worker_token
    auth = {"Authorization": f"Bearer {token}"}

    # submit
    r = signed_request(
        client,
        "POST",
        "/v1/tasks",
        user=user,
        body={
            "worker_name": name,
            "kind": "command",
            "payload": "echo hi",
            "collect": ["outputs/*.log"],
            "limits": {"max_total_size_bytes": 1024 * 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]

    # worker poll IDLE -> gets task RUNNING (wrapped in SignedTask)
    r = client.post(
        "/v1/worker/poll",
        headers=auth,
        json={"status": "IDLE", "current_task_id": None},
    )
    assert r.status_code == 200
    j = r.json()
    assert j["task"] is not None
    assert j["task"]["task"]["task_id"] == tid
    assert j["task"]["task"]["state"] == "RUNNING"
    assert j["task"]["signature_b64"]
    assert j["task"]["server_key_fingerprint"].startswith("SHA256:")

    # worker uploads logs
    payload = b"hello world\n"
    r = client.post(
        "/v1/worker/log",
        headers=auth,
        json={
            "task_id": tid,
            "seq": 0,
            "stream": "stdout",
            "data_b64": base64.b64encode(payload).decode(),
        },
    )
    assert r.status_code == 200

    # ctl tails log
    r = signed_request(
        client,
        "GET",
        f"/v1/tasks/{tid}/log?since_seq=0&stream=stdout",
        user=user,
    )
    assert r.status_code == 200
    j = r.json()
    assert base64.b64decode(j["data_b64"]) == payload
    assert j["seq"] == len(payload)

    # worker uploads artifact blob
    art_data = b"line1\nline2\n"
    sha = hashlib.sha256(art_data).hexdigest()
    files = {"file": ("a.log", io.BytesIO(art_data), "application/octet-stream")}
    r = client.post(
        "/v1/worker/blob",
        headers=auth,
        data={"task_id": tid, "path": "outputs/a.log", "sha256": sha},
        files=files,
    )
    assert r.status_code == 200, r.text

    # worker finishes
    r = client.post(
        "/v1/worker/finish",
        headers=auth,
        json={
            "task_id": tid,
            "exit_code": 0,
            "final_pwd": "/home/me/exp1",
            "artifacts": [{"path": "outputs/a.log", "size": len(art_data), "sha256": sha}],
            "error": None,
        },
    )
    assert r.status_code == 200

    # ctl gets COMPLETED + artifact list
    r = signed_request(client, "GET", f"/v1/tasks/{tid}", user=user)
    j = r.json()
    assert j["state"] == "COMPLETED"
    assert j["exit_code"] == 0
    assert j["final_pwd"] == "/home/me/exp1"
    assert len(j["artifacts"]) == 1
    assert j["artifacts"][0]["sha256"] == sha

    # ctl downloads artifact
    r = signed_request(
        client,
        "GET",
        f"/v1/tasks/{tid}/artifacts/outputs/a.log",
        user=user,
    )
    assert r.status_code == 200
    assert r.content == art_data


def test_cancel_running_task_via_poll(client, user, worker_token) -> None:
    name, token = worker_token
    auth = {"Authorization": f"Bearer {token}"}
    r = signed_request(
        client,
        "POST",
        "/v1/tasks",
        user=user,
        body={
            "worker_name": name,
            "kind": "command",
            "payload": "sleep 30",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]

    # worker picks it up
    r = client.post("/v1/worker/poll", headers=auth, json={"status": "IDLE"})
    assert r.json()["task"]["task"]["task_id"] == tid

    # ctl cancels
    rc = signed_request(client, "POST", f"/v1/tasks/{tid}/cancel", user=user, body={})
    assert rc.status_code == 200
    assert rc.json()["state"] == "CANCELLING"

    # worker polls again with current_task_id -> sees cancel signal
    r = client.post(
        "/v1/worker/poll",
        headers=auth,
        json={"status": "BUSY", "current_task_id": tid},
    )
    j = r.json()
    assert j["cancel_task_id"] == tid

    # worker finishes with error
    r = client.post(
        "/v1/worker/finish",
        headers=auth,
        json={
            "task_id": tid,
            "exit_code": -15,
            "final_pwd": None,
            "artifacts": [],
            "error": "cancelled",
        },
    )
    assert r.status_code == 200

    r = signed_request(client, "GET", f"/v1/tasks/{tid}", user=user)
    assert r.json()["state"] == "CANCELLED"


def test_log_long_poll_returns_empty_after_timeout(client, user, worker_token) -> None:
    name, _ = worker_token
    r = signed_request(
        client,
        "POST",
        "/v1/tasks",
        user=user,
        body={
            "worker_name": name,
            "kind": "command",
            "payload": "x",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]
    r = signed_request(
        client, "GET", f"/v1/tasks/{tid}/log?since_seq=0&stream=stdout", user=user
    )
    assert r.status_code == 200
    j = r.json()
    assert j["data_b64"] == ""
    assert j["eof"] is False  # task is still QUEUED


def test_blob_sha_mismatch_rejected(client, user, worker_token) -> None:
    name, token = worker_token
    auth = {"Authorization": f"Bearer {token}"}
    r = signed_request(
        client,
        "POST",
        "/v1/tasks",
        user=user,
        body={
            "worker_name": name,
            "kind": "command",
            "payload": "x",
            "collect": ["*"],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]
    files = {"file": ("a.log", io.BytesIO(b"abc"), "application/octet-stream")}
    r = client.post(
        "/v1/worker/blob",
        headers=auth,
        data={"task_id": tid, "path": "a.log", "sha256": "00" * 32},
        files=files,
    )
    assert r.status_code == 422


def test_worker_init_with_register_code(client) -> None:
    from remote_executor.server import workers_repo

    conn = client.app.state.conn
    code = workers_repo.create_or_replace_register_code(conn, "newbie", ttl_sec=600)
    r = client.post("/v1/worker/init", json={"register_code": code, "name": "newbie"})
    assert r.status_code == 200, r.text
    assert "worker_token" in r.json()


def test_worker_init_bad_code(client) -> None:
    r = client.post("/v1/worker/init", json={"register_code": "nope", "name": "newbie2"})
    assert r.status_code == 401
