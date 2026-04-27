"""Per-user controller-message inbox."""

from __future__ import annotations

from pathlib import Path

import pytest

from remote_executor.server import db, messages_repo


@pytest.fixture
def conn(tmp_path: Path):
    from types import SimpleNamespace

    c = db.connect(tmp_path / "re.sqlite")
    db.bootstrap(c)
    cur = c.execute(
        "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
        " VALUES (?,?,?,?)",
        ("alice", "h", "s", "2026-01-01T00:00:00Z"),
    )
    alice_id = cur.lastrowid
    cur = c.execute(
        "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
        " VALUES (?,?,?,?)",
        ("bob", "h", "s", "2026-01-01T00:00:00Z"),
    )
    bob_id = cur.lastrowid
    ns = SimpleNamespace(conn=c, alice_id=alice_id, bob_id=bob_id)
    yield ns
    c.close()


def test_enqueue_and_fetch_unread(conn) -> None:
    m = messages_repo.enqueue(
        conn.conn,
        user_id=conn.alice_id,
        kind="task_state",
        task_id="t1",
        worker_name="w1",
        error=None,
        payload={"state": "COMPLETED"},
    )
    assert m.id >= 1
    msgs = messages_repo.fetch_unread(conn.conn, user_id=conn.alice_id)
    assert len(msgs) == 1
    assert msgs[0].kind == "task_state"
    assert msgs[0].task_id == "t1"
    assert msgs[0].worker_name == "w1"
    assert msgs[0].payload == {"state": "COMPLETED"}


def test_per_user_isolation(conn) -> None:
    messages_repo.enqueue(
        conn.conn, user_id=conn.alice_id, kind="task_state", payload={"x": 1}
    )
    messages_repo.enqueue(
        conn.conn, user_id=conn.bob_id, kind="task_state", payload={"y": 2}
    )
    a = messages_repo.fetch_unread(conn.conn, user_id=conn.alice_id)
    b = messages_repo.fetch_unread(conn.conn, user_id=conn.bob_id)
    assert len(a) == 1 and a[0].payload == {"x": 1}
    assert len(b) == 1 and b[0].payload == {"y": 2}


def test_since_id_filter(conn) -> None:
    ids = [
        messages_repo.enqueue(
            conn.conn, user_id=conn.alice_id, kind="task_state", payload={"i": i}
        ).id
        for i in range(3)
    ]
    after_first = messages_repo.fetch_unread(conn.conn, user_id=conn.alice_id, since_id=ids[0])
    assert [m.id for m in after_first] == ids[1:]


def test_ack_marks_read(conn) -> None:
    m1 = messages_repo.enqueue(conn.conn, user_id=conn.alice_id, kind="task_state", payload={})
    m2 = messages_repo.enqueue(conn.conn, user_id=conn.alice_id, kind="task_state", payload={})
    messages_repo.ack(conn.conn, user_id=conn.alice_id, ids=[m1.id])
    rest = messages_repo.fetch_unread(conn.conn, user_id=conn.alice_id)
    assert [m.id for m in rest] == [m2.id]


def test_ack_does_not_cross_users(conn) -> None:
    m = messages_repo.enqueue(conn.conn, user_id=conn.alice_id, kind="task_state", payload={})
    # bob tries to ack alice's message — must be a no-op
    n = messages_repo.ack(conn.conn, user_id=conn.bob_id, ids=[m.id])
    assert n == 0
    assert len(messages_repo.fetch_unread(conn.conn, user_id=conn.alice_id)) == 1


def test_lookup_user_id_by_name(conn) -> None:
    assert messages_repo.lookup_user_id_by_name(conn.conn, "alice") == conn.alice_id
    assert messages_repo.lookup_user_id_by_name(conn.conn, "ghost") is None
