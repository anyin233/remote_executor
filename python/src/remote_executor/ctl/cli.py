"""``remote-executor ctl ...`` CLI."""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

import typer

from ..shared.models import TaskKind, TaskLimits
from .client import CtlClient, CtlError
from .signer import AgentSigner, KeyFileSigner, Signer

app = typer.Typer(name="ctl", help="Controller CLI (interactive use)", no_args_is_help=True)


def _config_dir() -> Path:
    base = os.environ.get("REMOTE_EXECUTOR_CONFIG_DIR")
    if base:
        return Path(base)
    return Path.home() / ".config" / "remote-executor"


def _session_path() -> Path:
    return _config_dir() / "session.json"


def _save_session(
    server_url: str,
    token: str,
    fingerprint: str,
    expires_at: str,
    *,
    ssh_key: Path | None = None,
) -> None:
    p = _session_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    payload: dict = {
        "server_url": server_url,
        "session_token": token,
        "fingerprint": fingerprint,
        "expires_at": expires_at,
    }
    if ssh_key is not None:
        payload["ssh_key"] = str(ssh_key)
    p.write_text(json.dumps(payload, indent=2, sort_keys=True))
    try:
        p.chmod(0o600)
    except OSError:  # pragma: no cover
        pass


def _load_session() -> dict | None:
    p = _session_path()
    if not p.exists():
        return None
    return json.loads(p.read_text())


def _clear_session() -> None:
    p = _session_path()
    if p.exists():
        p.unlink()


def _build_signer(ssh_key: Path | None, ssh_fingerprint: str | None) -> Signer:
    if ssh_key:
        return KeyFileSigner.from_openssh_file(ssh_key)
    return AgentSigner.from_env(fingerprint=ssh_fingerprint)


def _client_from_session(signer: Signer | None = None) -> CtlClient:
    sess = _load_session()
    if sess is None:
        typer.echo("not logged in; run 'ctl login' first", err=True)
        raise typer.Exit(2)
    if signer is None:
        # Prefer the key path captured at login time; otherwise fall back to
        # ssh-agent. This keeps headless boxes working out of the box.
        key = sess.get("ssh_key")
        if key:
            signer = KeyFileSigner.from_openssh_file(Path(key))
        else:
            signer = AgentSigner.from_env(fingerprint=sess["fingerprint"])
    return CtlClient(sess["server_url"], signer, session_token=sess["session_token"])


# --------------------------------------------------------------------------
# Login / logout
# --------------------------------------------------------------------------


@app.command("login")
def login_cmd(
    server: str = typer.Option(..., "--server", help="https://re.example.com:8443"),
    username: str = typer.Option(..., "--username", "-u"),
    ssh_key: Path = typer.Option(None, "--ssh-key", help="OpenSSH private-key file"),
    ssh_fingerprint: str = typer.Option(None, "--ssh-fingerprint"),
    no_verify: bool = typer.Option(False, "--no-verify-tls"),
) -> None:
    signer = _build_signer(ssh_key, ssh_fingerprint)
    pw = typer.prompt("Password", hide_input=True)
    code = typer.prompt("TOTP code")
    cli = CtlClient(server, signer, verify=not no_verify)
    try:
        resp = cli.login(username, pw, code)
    except CtlError as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(2) from None
    _save_session(
        server,
        resp.session_token,
        signer.fingerprint,
        resp.expires_at.isoformat(),
        ssh_key=ssh_key,
    )
    typer.echo(f"logged in as {username} until {resp.expires_at}")


@app.command("logout")
def logout_cmd() -> None:
    sess = _load_session()
    if sess is None:
        typer.echo("not logged in")
        return
    try:
        cli = _client_from_session()
        cli.logout()
    except Exception:  # noqa: BLE001
        pass
    _clear_session()
    typer.echo("logged out")


# --------------------------------------------------------------------------
# Workers / tasks
# --------------------------------------------------------------------------


worker_app = typer.Typer(no_args_is_help=True)
app.add_typer(worker_app, name="worker")


@worker_app.command("list")
def worker_list() -> None:
    cli = _client_from_session()
    for w in cli.list_workers():
        typer.echo(
            f"{w['name']:<20} {w.get('status') or '-':<8}"
            f" pwd={w.get('current_pwd') or '-'} task={w.get('current_task_id') or '-'}"
        )


@app.command("submit")
def submit_cmd(
    worker: str = typer.Argument(...),
    cmd: str = typer.Option(None, "-c", help="single command"),
    file: Path = typer.Option(None, "-f", help="script file"),
    collect: str = typer.Option(None, "--collect", help="comma-separated globs"),
    timeout: int = typer.Option(None, "--timeout"),
    max_size: int = typer.Option(None, "--max-size"),
    max_files: int = typer.Option(None, "--max-files"),
) -> None:
    if (cmd is None) == (file is None):
        typer.echo("exactly one of -c or -f is required", err=True)
        raise typer.Exit(2)
    if cmd is not None:
        kind = TaskKind.command
        payload = cmd
    else:
        kind = TaskKind.script
        payload = file.read_text()
    limits = TaskLimits(
        max_total_size_bytes=max_size or 100 * 1024 * 1024,
        max_files=max_files or 1000,
        timeout_sec=timeout,
    )
    cli = _client_from_session()
    t = cli.submit(
        worker,
        kind=kind,
        payload=payload,
        collect=[p.strip() for p in collect.split(",")] if collect else [],
        limits=limits,
    )
    typer.echo(t.task_id)


@app.command("status")
def status_cmd(task_id: str = typer.Argument(...)) -> None:
    cli = _client_from_session()
    t = cli.get_task(task_id)
    typer.echo(t.model_dump_json(indent=2))


@app.command("cancel")
def cancel_cmd(task_id: str = typer.Argument(...)) -> None:
    cli = _client_from_session()
    t = cli.cancel_task(task_id)
    typer.echo(t.state.value)


@app.command("tail")
def tail_cmd(
    task_id: str = typer.Argument(...),
    stream: str = typer.Option("stdout", "--stream"),
) -> None:
    cli = _client_from_session()
    seq = 0
    while True:
        resp = cli.tail_log(task_id, since_seq=seq, stream=stream)
        data = base64.b64decode(resp["data_b64"]) if resp["data_b64"] else b""
        if data:
            typer.echo(data.decode(errors="replace"), nl=False)
            seq = resp["seq"]
        if resp.get("eof"):
            return
        if not data:
            time.sleep(0.5)


@app.command("pull")
def pull_cmd(
    task_id: str = typer.Argument(...),
    out: Path = typer.Option(Path("."), "--out"),
) -> None:
    cli = _client_from_session()
    t = cli.get_task(task_id)
    out.mkdir(parents=True, exist_ok=True)
    for art in t.artifacts:
        data = cli.download_artifact(task_id, art.path)
        dest = out / art.path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        typer.echo(f"{dest} ({art.size} bytes)")


@app.command("fetch")
def fetch_cmd(
    worker: str = typer.Argument(...),
    path: str = typer.Option(..., "--path"),
    glob: str = typer.Option(..., "--glob"),
) -> None:
    cli = _client_from_session()
    t = cli.fetch(worker, path=path, glob=glob)
    typer.echo(t.task_id)


@app.command("events")
def events_cmd(
    since_id: int = typer.Option(0, "--since"),
    watch: bool = typer.Option(False, "--watch", help="long-poll loop"),
    include_read: bool = typer.Option(False, "--all", help="include already-read messages"),
    ack: bool = typer.Option(True, "--ack/--no-ack", help="mark messages read after printing"),
) -> None:
    """Drain the controller-message inbox: terminal task states, worker errors,
    server errors. Each message describes WHICH task on WHICH worker hit
    WHICH error, with the original payload included for triage."""
    import time as _time

    cli = _client_from_session()
    cur = since_id
    while True:
        data = cli.fetch_messages(
            since_id=cur, include_read=include_read, long_poll=watch
        )
        msgs = data.get("messages") or []
        for m in msgs:
            kind = m["kind"]
            tid = m.get("task_id") or "-"
            worker_name = m.get("worker_name") or "-"
            err = m.get("error") or ""
            payload = m.get("payload") or {}
            state = payload.get("state", "")
            line = (
                f"#{m['id']:>5}  {m['created_at']}  {kind:<14}"
                f"  worker={worker_name}  task={tid}  state={state}"
            )
            typer.echo(line)
            if err:
                typer.echo(f"        error: {err}")
            cmd = payload.get("task_payload")
            if cmd:
                preview = cmd if len(cmd) <= 200 else (cmd[:200] + "...")
                typer.echo(f"        cmd:   {preview}")
            if "exit_code" in payload and payload["exit_code"] is not None:
                typer.echo(f"        exit:  {payload['exit_code']}")
        if msgs:
            cur = max(cur, data.get("next_since_id", cur))
            if ack:
                cli.ack_messages([m["id"] for m in msgs])
        if not watch:
            return
        if not msgs:
            _time.sleep(0.5)
