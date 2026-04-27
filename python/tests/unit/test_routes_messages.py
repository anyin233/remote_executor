"""HTTP-level tests for /v1/messages and the auto-enqueue hooks."""

from __future__ import annotations

from tests.unit.conftest import signed_request  # type: ignore[import-not-found]


def test_messages_empty_initially(client, user) -> None:
    r = signed_request(client, "GET", "/v1/messages?since_id=0", user=user)
    assert r.status_code == 200
    j = r.json()
    assert j["messages"] == []
    assert j["next_since_id"] == 0


def test_terminal_finish_enqueues_message(client, user, worker_token) -> None:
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
            "payload": "echo ok",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]

    # Worker poll -> RUNNING, then finish ok
    r = client.post(
        "/v1/worker/poll",
        headers=auth,
        json={"status": "IDLE", "current_task_id": None},
    )
    assert r.status_code == 200
    assert r.json()["task"]["task"]["task_id"] == tid

    r = client.post(
        "/v1/worker/finish",
        headers=auth,
        json={
            "task_id": tid,
            "exit_code": 0,
            "final_pwd": "/tmp",
            "artifacts": [],
            "error": None,
        },
    )
    assert r.status_code == 200

    # Submitter must now have one message in their inbox.
    r = signed_request(client, "GET", "/v1/messages?since_id=0", user=user)
    j = r.json()
    assert len(j["messages"]) == 1
    msg = j["messages"][0]
    assert msg["kind"] == "task_state"
    assert msg["task_id"] == tid
    assert msg["worker_name"] == name
    assert msg["payload"]["state"] == "COMPLETED"
    assert msg["payload"]["exit_code"] == 0
    assert msg["payload"]["task_payload"] == "echo ok"


def test_failed_task_enqueues_worker_error_with_detail(client, user, worker_token) -> None:
    """A worker reporting an error produces a 'worker_error' message that
    carries the *exact* error text and points at the task + worker."""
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
            "payload": "false",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]
    client.post("/v1/worker/poll", headers=auth, json={"status": "IDLE"})
    client.post(
        "/v1/worker/finish",
        headers=auth,
        json={
            "task_id": tid,
            "exit_code": 1,
            "final_pwd": None,
            "artifacts": [],
            "error": "kill_timeout: subprocess refused SIGKILL",
        },
    )

    r = signed_request(client, "GET", "/v1/messages?since_id=0", user=user)
    msgs = r.json()["messages"]
    assert len(msgs) == 1
    msg = msgs[0]
    assert msg["kind"] == "worker_error"
    assert msg["task_id"] == tid
    assert msg["worker_name"] == name
    assert msg["error"] == "kill_timeout: subprocess refused SIGKILL"
    assert msg["payload"]["state"] == "FAILED"
    assert msg["payload"]["task_payload"] == "false"


def test_cancel_queued_enqueues_message(client, user, worker_token) -> None:
    name, _ = worker_token
    r = signed_request(
        client,
        "POST",
        "/v1/tasks",
        user=user,
        body={
            "worker_name": name,
            "kind": "command",
            "payload": "noop",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]
    rc = signed_request(client, "POST", f"/v1/tasks/{tid}/cancel", user=user, body={})
    assert rc.json()["state"] == "CANCELLED"

    r = signed_request(client, "GET", "/v1/messages?since_id=0", user=user)
    msgs = r.json()["messages"]
    assert any(m["task_id"] == tid and m["payload"]["state"] == "CANCELLED" for m in msgs)


def test_ack_marks_messages_read(client, user, worker_token) -> None:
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
            "payload": "echo",
            "collect": [],
            "limits": {"max_total_size_bytes": 1024, "max_files": 10},
        },
    )
    tid = r.json()["task_id"]
    client.post("/v1/worker/poll", headers=auth, json={"status": "IDLE"})
    client.post(
        "/v1/worker/finish",
        headers=auth,
        json={
            "task_id": tid,
            "exit_code": 0,
            "final_pwd": "/x",
            "artifacts": [],
            "error": None,
        },
    )
    msgs = signed_request(client, "GET", "/v1/messages?since_id=0", user=user).json()["messages"]
    assert len(msgs) == 1
    ack = signed_request(
        client, "POST", "/v1/messages/ack", user=user, body={"ids": [msgs[0]["id"]]}
    )
    assert ack.json()["acked"] == 1
    # second call returns nothing unread
    rest = signed_request(client, "GET", "/v1/messages?since_id=0", user=user).json()
    assert rest["messages"] == []
    # but include_read=true still shows it
    all_ = signed_request(
        client, "GET", "/v1/messages?since_id=0&include_read=true", user=user
    ).json()
    assert len(all_["messages"]) == 1


def test_ack_other_users_message_is_noop(client, user, worker_token, app) -> None:
    """A user must not be able to ack another user's messages."""
    from remote_executor.server import messages_repo, users_repo

    name, _ = worker_token
    # create bob, give him a message
    conn = app.state.conn
    bid, _, _ = users_repo.create_user(conn, username="bob", password="pw")
    m = messages_repo.enqueue(
        conn, user_id=bid, kind="task_state", task_id="x", worker_name=name, payload={"state": "COMPLETED"}
    )

    # alice tries to ack bob's message
    ack = signed_request(
        client, "POST", "/v1/messages/ack", user=user, body={"ids": [m.id]}
    )
    assert ack.json()["acked"] == 0
    # message remains unread for bob
    leftover = messages_repo.fetch_unread(conn, user_id=bid)
    assert len(leftover) == 1
