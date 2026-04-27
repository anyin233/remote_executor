"""Smoke tests for the CLI surface (typer CliRunner)."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from remote_executor.cli import app as root_app


def test_root_help_lists_subcommands() -> None:
    runner = CliRunner()
    result = runner.invoke(root_app, ["--help"])
    assert result.exit_code == 0
    out = result.output
    assert "server" in out
    assert "worker" in out
    assert "ctl" in out


def test_server_user_create_then_token_issue(tmp_path: Path) -> None:
    runner = CliRunner()
    data_dir = tmp_path / "data"

    res = runner.invoke(
        root_app,
        [
            "server",
            "user",
            "create",
            "--name",
            "alice",
            "--password",
            "hunter2",
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "TOTP secret" in res.output
    assert "Recovery codes" in res.output

    res = runner.invoke(
        root_app,
        [
            "server",
            "token",
            "issue",
            "--worker",
            "lab-w1",
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "register code" in res.output


def test_server_pubkey_add_list_revoke(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    runner = CliRunner()
    data_dir = tmp_path / "data"
    runner.invoke(
        root_app,
        [
            "server",
            "user",
            "create",
            "--name",
            "alice",
            "--password",
            "x",
            "--data-dir",
            str(data_dir),
        ],
    )

    priv = Ed25519PrivateKey.generate()
    pub_text = priv.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    ).decode()
    pub_file = tmp_path / "k.pub"
    pub_file.write_text(pub_text)

    res = runner.invoke(
        root_app,
        [
            "server",
            "user",
            "pubkey",
            "add",
            "--user",
            "alice",
            "--pub",
            str(pub_file),
            "--label",
            "laptop",
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    fp = res.output.strip()
    assert fp.startswith("SHA256:")

    res = runner.invoke(
        root_app,
        [
            "server",
            "user",
            "pubkey",
            "list",
            "--user",
            "alice",
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res.exit_code == 0
    assert fp in res.output

    res = runner.invoke(
        root_app,
        [
            "server",
            "user",
            "pubkey",
            "revoke",
            "--user",
            "alice",
            "--fingerprint",
            fp,
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res.exit_code == 0
    assert "revoked" in res.output


def test_worker_init_requires_running_server(tmp_path: Path) -> None:
    """worker init connecting to a non-existent server should fail with a clean error."""
    runner = CliRunner()
    res = runner.invoke(
        root_app,
        [
            "worker",
            "init",
            "--server",
            "http://127.0.0.1:1",  # closed port
            "--code",
            "deadbeef",
            "--name",
            "x",
            "--workdir",
            str(tmp_path),
            "--state-file",
            str(tmp_path / "state.json"),
        ],
    )
    assert res.exit_code != 0


def test_ctl_subcommands_visible() -> None:
    runner = CliRunner()
    res = runner.invoke(root_app, ["ctl", "--help"])
    assert res.exit_code == 0
    out = res.output
    for cmd in ("login", "logout", "submit", "tail", "cancel", "pull", "fetch", "status"):
        assert cmd in out
