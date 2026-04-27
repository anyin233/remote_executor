"""Tests for the __RE_PWD__ marker parser."""

from __future__ import annotations

from remote_executor.worker import pwd_state


def test_parse_marker_at_end() -> None:
    out = b"hello world\n__RE_PWD__:/home/me/exp1\n"
    pwd, stripped = pwd_state.extract_pwd_marker(out)
    assert pwd == "/home/me/exp1"
    assert stripped == b"hello world\n"


def test_no_marker_returns_none() -> None:
    out = b"hello\n"
    pwd, stripped = pwd_state.extract_pwd_marker(out)
    assert pwd is None
    assert stripped == out


def test_marker_with_trailing_whitespace() -> None:
    out = b"x\n__RE_PWD__:/a/b\n   \n"
    pwd, stripped = pwd_state.extract_pwd_marker(out)
    assert pwd == "/a/b"
    assert b"__RE_PWD__" not in stripped


def test_marker_only_at_end_not_middle() -> None:
    out = b"line1\n__RE_PWD__:/middle\nmore output here\n"
    # the marker is only respected at the very end of stdout
    pwd, stripped = pwd_state.extract_pwd_marker(out)
    assert pwd is None
    assert stripped == out


def test_marker_with_multibyte_path() -> None:
    out = "echo\n__RE_PWD__:/tmp/数据/exp\n".encode("utf-8")
    pwd, stripped = pwd_state.extract_pwd_marker(out)
    assert pwd == "/tmp/数据/exp"
    assert stripped == b"echo\n"


def test_wrap_payload_command_includes_marker() -> None:
    wrapped = pwd_state.wrap_payload_command("ls", "/tmp")
    # must cd first, then run user command in a subshell, then print marker
    assert "cd '/tmp'" in wrapped
    assert "__RE_PWD__:" in wrapped
    assert "ls" in wrapped


def test_wrap_payload_handles_pwd_with_quote() -> None:
    # If the saved pwd has a single quote, the wrapper must still produce a valid bash invocation
    wrapped = pwd_state.wrap_payload_command("ls", "/tmp/it's")
    assert "ls" in wrapped
    # Sanity: the resulting wrapper string is a valid bash -c argument
    # (we don't execute here; bash quoting test handled elsewhere)
    assert "__RE_PWD__:" in wrapped
