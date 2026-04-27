"""Worker registration, token issuance, status updates."""

from __future__ import annotations

from pathlib import Path

import pytest

from remote_executor.server import db, workers_repo


@pytest.fixture
def conn(tmp_path: Path):
    c = db.connect(tmp_path / "re.sqlite")
    db.bootstrap(c)
    yield c
    c.close()


class TestRegister:
    def test_issue_register_code(self, conn) -> None:
        code = workers_repo.create_or_replace_register_code(conn, "w1", ttl_sec=600)
        assert isinstance(code, str)
        assert len(code) >= 16

        rows = conn.execute("SELECT * FROM workers WHERE name=?", ("w1",)).fetchall()
        assert len(rows) == 1
        assert rows[0]["register_code_hash"] is not None
        assert rows[0]["token_hash"] is None

    def test_finalize_with_register_code(self, conn) -> None:
        code = workers_repo.create_or_replace_register_code(conn, "w1", ttl_sec=600)
        token, wid = workers_repo.finalize_register(conn, name="w1", register_code=code)
        assert isinstance(token, str)
        assert isinstance(wid, int)
        # second use must fail
        with pytest.raises(workers_repo.InvalidRegisterCode):
            workers_repo.finalize_register(conn, name="w1", register_code=code)

    def test_finalize_wrong_code_rejected(self, conn) -> None:
        workers_repo.create_or_replace_register_code(conn, "w1", ttl_sec=600)
        with pytest.raises(workers_repo.InvalidRegisterCode):
            workers_repo.finalize_register(conn, name="w1", register_code="xxxxxxxxx")

    def test_finalize_expired_rejected(self, conn) -> None:
        code = workers_repo.create_or_replace_register_code(conn, "w1", ttl_sec=-1)
        with pytest.raises(workers_repo.InvalidRegisterCode):
            workers_repo.finalize_register(conn, name="w1", register_code=code)

    def test_replace_register_code(self, conn) -> None:
        c1 = workers_repo.create_or_replace_register_code(conn, "w", ttl_sec=600)
        c2 = workers_repo.create_or_replace_register_code(conn, "w", ttl_sec=600)
        assert c1 != c2
        with pytest.raises(workers_repo.InvalidRegisterCode):
            workers_repo.finalize_register(conn, name="w", register_code=c1)
        token, _ = workers_repo.finalize_register(conn, name="w", register_code=c2)
        assert token


class TestLookup:
    def test_lookup_by_token(self, conn) -> None:
        code = workers_repo.create_or_replace_register_code(conn, "w1", ttl_sec=600)
        token, wid = workers_repo.finalize_register(conn, name="w1", register_code=code)
        w = workers_repo.lookup_by_token(conn, token)
        assert w is not None
        assert w.name == "w1"
        assert w.id == wid
        assert workers_repo.lookup_by_token(conn, "nope") is None

    def test_revoke_invalidates_token(self, conn) -> None:
        code = workers_repo.create_or_replace_register_code(conn, "w1", ttl_sec=600)
        token, _ = workers_repo.finalize_register(conn, name="w1", register_code=code)
        workers_repo.revoke(conn, "w1")
        assert workers_repo.lookup_by_token(conn, token) is None


class TestStatus:
    def test_update_and_list(self, conn) -> None:
        code = workers_repo.create_or_replace_register_code(conn, "w1", ttl_sec=600)
        token, _ = workers_repo.finalize_register(conn, name="w1", register_code=code)

        workers_repo.update_status(
            conn,
            name="w1",
            status="IDLE",
            current_pwd="/tmp",
            current_task_id=None,
        )
        listed = workers_repo.list_all(conn)
        assert len(listed) == 1
        assert listed[0].name == "w1"
        assert listed[0].status == "IDLE"
        assert listed[0].current_pwd == "/tmp"
        assert listed[0].last_poll_at is not None
