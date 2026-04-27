"""Subprocess execution + cancel tests."""

from __future__ import annotations

import time

import pytest

from remote_executor.worker import pwd_state
from remote_executor.worker.executor import TaskExecutor


def test_run_echo_exits_zero(tmp_path) -> None:
    payload = pwd_state.wrap_payload_command("echo hello", str(tmp_path))
    ex = TaskExecutor(payload)
    ex.start()
    code = ex.wait(timeout=10)
    assert code == 0
    assert b"hello" in ex.stdout
    pwd_seen, _ = pwd_state.extract_pwd_marker(ex.stdout)
    assert pwd_seen == str(tmp_path)


def test_capture_stderr(tmp_path) -> None:
    payload = pwd_state.wrap_payload_command("echo err >&2", str(tmp_path))
    ex = TaskExecutor(payload)
    ex.start()
    ex.wait(timeout=10)
    assert b"err" in ex.stderr


def test_drain_log_returns_incremental(tmp_path) -> None:
    payload = pwd_state.wrap_payload_command(
        "for i in 1 2 3; do echo $i; sleep 0.05; done", str(tmp_path)
    )
    ex = TaskExecutor(payload)
    ex.start()
    accumulated = b""
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and ex.is_running():
        data, _seq = ex.drain_log("stdout")
        accumulated += data
        time.sleep(0.05)
    ex.wait(timeout=5)
    # final flush
    data, _ = ex.drain_log("stdout")
    accumulated += data
    assert b"1" in accumulated and b"2" in accumulated and b"3" in accumulated


def test_cancel_sigterm_kills_quickly(tmp_path) -> None:
    payload = pwd_state.wrap_payload_command("sleep 30", str(tmp_path))
    ex = TaskExecutor(payload)
    ex.start()
    time.sleep(0.1)
    ex.request_cancel(sigterm_grace_sec=2.0)
    code = ex.wait(timeout=5)
    # SIGTERM gives a non-zero exit (typically 143 = 128+15)
    assert code != 0
    assert not ex.is_running()


def test_cancel_sigkill_after_grace(tmp_path) -> None:
    # bash trap that ignores SIGTERM: must be SIGKILLed
    payload = pwd_state.wrap_payload_command(
        "trap '' TERM; sleep 30", str(tmp_path)
    )
    ex = TaskExecutor(payload)
    ex.start()
    time.sleep(0.1)
    t0 = time.monotonic()
    ex.request_cancel(sigterm_grace_sec=0.5)
    code = ex.wait(timeout=5)
    elapsed = time.monotonic() - t0
    assert code != 0
    assert elapsed < 3.0
    assert not ex.is_running()


def test_double_cancel_is_safe(tmp_path) -> None:
    payload = pwd_state.wrap_payload_command("sleep 5", str(tmp_path))
    ex = TaskExecutor(payload)
    ex.start()
    ex.request_cancel(sigterm_grace_sec=1.0)
    ex.request_cancel(sigterm_grace_sec=1.0)
    ex.wait(timeout=5)
    assert not ex.is_running()


def test_wait_timeout_raises(tmp_path) -> None:
    payload = pwd_state.wrap_payload_command("sleep 10", str(tmp_path))
    ex = TaskExecutor(payload)
    ex.start()
    with pytest.raises(TimeoutError):
        ex.wait(timeout=0.2)
    ex.request_cancel(sigterm_grace_sec=1.0)
    ex.wait(timeout=5)
