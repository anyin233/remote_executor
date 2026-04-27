"""``remote-executor server ...`` CLI."""

from __future__ import annotations

import sys
from pathlib import Path

import typer

from . import audit, db, users_repo, workers_repo
from .settings import Settings

app = typer.Typer(name="server", help="Server-side admin & runtime", no_args_is_help=True)
user_app = typer.Typer(no_args_is_help=True)
pubkey_app = typer.Typer(no_args_is_help=True)
token_app = typer.Typer(no_args_is_help=True)

app.add_typer(user_app, name="user")
user_app.add_typer(pubkey_app, name="pubkey")
app.add_typer(token_app, name="token")


def _load_settings(config: Path | None, *, default_data_dir: Path | None = None) -> Settings:
    if config is not None and config.exists():
        try:
            import tomllib  # type: ignore[unresolved-import]
        except ImportError:  # pragma: no cover
            import tomli as tomllib  # type: ignore[no-redef]
        data = tomllib.loads(config.read_text())
        srv = data.get("server", {})
        sec = data.get("security", {})
        sto = data.get("storage", {})
        return Settings(
            data_dir=Path(srv.get("data_dir", default_data_dir or "/var/lib/remote-executor")),
            public_url=srv.get("public_url", "http://127.0.0.1:8000"),
            bind_host=srv.get("bind_host", "0.0.0.0"),
            bind_port=int(srv.get("bind_port", 8000)),
            session_ttl_hours=int(sec.get("session_ttl_hours", 12)),
            totp_issuer=sec.get("totp_issuer", "RemoteExecutor"),
            worker_register_code_ttl_sec=int(sec.get("worker_register_code_ttl_sec", 600)),
            soft_quota_bytes=int(sto.get("soft_quota_bytes", 50 * 1024**3)),
            default_ttl_days=int(sto.get("default_ttl_days", 7)),
            hard_min_free_pct=int(sto.get("hard_min_free_pct", 5)),
        )
    return Settings(data_dir=Path(default_data_dir or "/var/lib/remote-executor"))


def _open_db(settings: Settings):
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    conn = db.connect(settings.db_path)
    db.bootstrap(conn)
    return conn


@app.command("run")
def run_cmd(
    config: Path = typer.Option(None, "--config", "-c"),
    bind: str = typer.Option(None, "--bind", help="host:port override"),
) -> None:
    """Run the FastAPI server via uvicorn."""
    import uvicorn

    settings = _load_settings(config)
    if bind:
        host, _, port = bind.partition(":")
        settings = Settings(  # type: ignore[call-arg]
            data_dir=settings.data_dir,
            public_url=settings.public_url,
            bind_host=host or settings.bind_host,
            bind_port=int(port) if port else settings.bind_port,
            session_ttl_hours=settings.session_ttl_hours,
            totp_issuer=settings.totp_issuer,
            worker_register_code_ttl_sec=settings.worker_register_code_ttl_sec,
            soft_quota_bytes=settings.soft_quota_bytes,
            default_ttl_days=settings.default_ttl_days,
            hard_min_free_pct=settings.hard_min_free_pct,
        )

    from .app import create_app

    app_inst = create_app(settings)
    uvicorn.run(app_inst, host=settings.bind_host, port=settings.bind_port)


@user_app.command("create")
def user_create(
    name: str = typer.Option(..., "--name"),
    config: Path = typer.Option(None, "--config", "-c"),
    data_dir: Path = typer.Option(None, "--data-dir"),
    password: str = typer.Option(
        None, "--password", help="(optional) explicit password; otherwise prompted"
    ),
) -> None:
    """Create a user with auto-generated TOTP secret + 10 recovery codes."""
    settings = _load_settings(config, default_data_dir=data_dir)
    conn = _open_db(settings)
    if password is None:
        password = typer.prompt("Password", hide_input=True, confirmation_prompt=True)
    uid, secret, codes = users_repo.create_user(conn, username=name, password=password)
    audit.log(conn, actor="server-cli", action="user.create", target=name)
    typer.echo(f"User created: id={uid}")
    typer.echo(f"TOTP secret (otpauth://totp/{settings.totp_issuer}:{name}?secret={secret}):")
    typer.echo(f"  {secret}")
    typer.echo("Recovery codes (store somewhere safe; each is one-shot):")
    for c in codes:
        typer.echo(f"  {c}")


@user_app.command("revoke")
def user_revoke(
    name: str = typer.Option(..., "--name"),
    config: Path = typer.Option(None, "--config", "-c"),
    data_dir: Path = typer.Option(None, "--data-dir"),
) -> None:
    settings = _load_settings(config, default_data_dir=data_dir)
    conn = _open_db(settings)
    users_repo.revoke_user(conn, name)
    audit.log(conn, actor="server-cli", action="user.revoke", target=name)
    typer.echo(f"revoked: {name}")


@user_app.command("passwd")
def user_passwd(
    name: str = typer.Option(..., "--name"),
    config: Path = typer.Option(None, "--config", "-c"),
    data_dir: Path = typer.Option(None, "--data-dir"),
) -> None:
    settings = _load_settings(config, default_data_dir=data_dir)
    conn = _open_db(settings)
    new = typer.prompt("New password", hide_input=True, confirmation_prompt=True)
    users_repo.set_password(conn, name, new)
    audit.log(conn, actor="server-cli", action="user.passwd", target=name)
    typer.echo("password updated")


@pubkey_app.command("add")
def pubkey_add(
    user: str = typer.Option(..., "--user"),
    label: str = typer.Option(None, "--label"),
    pub: Path = typer.Option(..., "--pub", help="OpenSSH public key file"),
    config: Path = typer.Option(None, "--config", "-c"),
    data_dir: Path = typer.Option(None, "--data-dir"),
) -> None:
    settings = _load_settings(config, default_data_dir=data_dir)
    conn = _open_db(settings)
    u = users_repo.get_user(conn, user)
    if u is None:
        typer.echo(f"unknown user: {user}", err=True)
        raise typer.Exit(2)
    text = pub.read_text()
    from ..shared import signing as sg

    blob, _ = sg.parse_openssh_pubkey_text(text)
    fp = users_repo.add_pubkey(conn, user_id=u.id, pubkey_blob=blob, label=label)
    audit.log(conn, actor="server-cli", action="pubkey.add", target=user, key_fingerprint=fp)
    typer.echo(fp)


@pubkey_app.command("list")
def pubkey_list(
    user: str = typer.Option(..., "--user"),
    config: Path = typer.Option(None, "--config", "-c"),
    data_dir: Path = typer.Option(None, "--data-dir"),
) -> None:
    settings = _load_settings(config, default_data_dir=data_dir)
    conn = _open_db(settings)
    u = users_repo.get_user(conn, user)
    if u is None:
        typer.echo(f"unknown user: {user}", err=True)
        raise typer.Exit(2)
    for k in users_repo.list_pubkeys(conn, u.id):
        rev = " (revoked)" if k["revoked_at"] else ""
        typer.echo(f"{k['fingerprint']}  {k['alg']}  {k.get('label') or ''}{rev}")


@pubkey_app.command("revoke")
def pubkey_revoke(
    user: str = typer.Option(..., "--user"),
    fingerprint: str = typer.Option(..., "--fingerprint"),
    config: Path = typer.Option(None, "--config", "-c"),
    data_dir: Path = typer.Option(None, "--data-dir"),
) -> None:
    settings = _load_settings(config, default_data_dir=data_dir)
    conn = _open_db(settings)
    u = users_repo.get_user(conn, user)
    if u is None:
        typer.echo(f"unknown user: {user}", err=True)
        raise typer.Exit(2)
    ok = users_repo.revoke_pubkey(conn, u.id, fingerprint)
    audit.log(
        conn, actor="server-cli", action="pubkey.revoke", target=user, key_fingerprint=fingerprint
    )
    typer.echo("revoked" if ok else "not found")


@token_app.command("issue")
def token_issue(
    worker: str = typer.Option(..., "--worker"),
    config: Path = typer.Option(None, "--config", "-c"),
    data_dir: Path = typer.Option(None, "--data-dir"),
) -> None:
    settings = _load_settings(config, default_data_dir=data_dir)
    conn = _open_db(settings)
    code = workers_repo.create_or_replace_register_code(
        conn, worker, ttl_sec=settings.worker_register_code_ttl_sec
    )
    audit.log(conn, actor="server-cli", action="worker.token.issue", target=worker)
    typer.echo(f"register code (valid {settings.worker_register_code_ttl_sec}s): {code}")


@token_app.command("revoke")
def token_revoke(
    worker: str = typer.Option(..., "--worker"),
    config: Path = typer.Option(None, "--config", "-c"),
    data_dir: Path = typer.Option(None, "--data-dir"),
) -> None:
    settings = _load_settings(config, default_data_dir=data_dir)
    conn = _open_db(settings)
    workers_repo.revoke(conn, worker)
    audit.log(conn, actor="server-cli", action="worker.token.revoke", target=worker)
    typer.echo("revoked")


@app.command("audit")
def audit_tail(
    n: int = typer.Option(20, "-n", help="number of recent events"),
    config: Path = typer.Option(None, "--config", "-c"),
    data_dir: Path = typer.Option(None, "--data-dir"),
) -> None:
    settings = _load_settings(config, default_data_dir=data_dir)
    conn = _open_db(settings)
    for ev in reversed(audit.tail(conn, n)):
        typer.echo(
            f"{ev['ts']} {ev['actor'] or '-'} {ev['action']} {ev['target'] or '-'}"
            f" fp={ev['key_fingerprint'] or '-'} {ev['metadata']}"
        )


# Avoid unused import (cli imported by tests)
sys  # noqa: B018
