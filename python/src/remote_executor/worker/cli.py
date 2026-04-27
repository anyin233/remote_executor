"""``remote-executor worker ...`` CLI."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import typer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..shared import task_signing
from .client import HttpxWorkerClient
from .config import WorkerConfig
from .runner import WorkerRunner

app = typer.Typer(name="worker", help="Worker (execution agent)", no_args_is_help=True)


def _state_path(name: str, custom: Path | None) -> Path:
    if custom is not None:
        return custom
    return Path.home() / ".local" / "state" / "remote-executor" / f"{name}.json"


@app.command("init")
def init_cmd(
    server: str = typer.Option(..., "--server"),
    code: str = typer.Option(..., "--code"),
    name: str = typer.Option(..., "--name"),
    workdir: Path = typer.Option(..., "--workdir"),
    state_file: Path = typer.Option(None, "--state-file"),
    no_verify: bool = typer.Option(False, "--no-verify-tls"),
) -> None:
    """One-shot worker registration: exchange a register code for a persistent token.

    Also generates a fresh ed25519 client keypair (public key uploaded to the
    server, private key kept on this host) and pins the server's task-signing
    public key returned in the response.
    """
    sp = _state_path(name, state_file)
    sp.parent.mkdir(parents=True, exist_ok=True)

    client_priv = Ed25519PrivateKey.generate()
    client_pub_blob = task_signing.public_blob(client_priv)
    client_pub_b64 = base64.b64encode(client_pub_blob).decode()

    client = HttpxWorkerClient(server, verify=not no_verify)
    resp = client.init(name=name, register_code=code, client_pubkey_b64=client_pub_b64)

    state = {
        "name": name,
        "server_url": server,
        "workdir": str(workdir),
        "worker_token": resp.worker_token,
        "worker_id": resp.worker_id,
        # client (worker) keypair — private stays here for future reverse signing
        "client_priv_pem": task_signing.dump_private_pem(client_priv).decode(),
        "client_pubkey_b64": client_pub_b64,
        # server's task-signing pubkey — pinned at init, used to verify each
        # incoming task before executing the payload.
        "server_pubkey_b64": resp.server_pubkey_b64,
        "server_key_fingerprint": resp.server_key_fingerprint,
    }
    sp.write_text(json.dumps(state, indent=2, sort_keys=True))
    sp.chmod(0o600)
    typer.echo(f"registered as worker {name} (id={resp.worker_id})")
    typer.echo(f"server task-signing fingerprint: {resp.server_key_fingerprint}")
    typer.echo(f"state: {sp}")


@app.command("run")
def run_cmd(
    name: str = typer.Option(None, "--name"),
    server: str = typer.Option(None, "--server"),
    workdir: Path = typer.Option(None, "--workdir"),
    state_file: Path = typer.Option(None, "--state-file"),
    poll_interval_sec: float = typer.Option(3.0, "--poll-interval"),
    no_verify: bool = typer.Option(False, "--no-verify-tls"),
) -> None:
    """Run the worker main loop."""
    if name is None or state_file is None:
        if name is None:
            typer.echo("--name is required", err=True)
            raise typer.Exit(2)
    sp = _state_path(name, state_file)
    if not sp.exists():
        typer.echo(f"no state for worker {name} at {sp}; run 'worker init' first", err=True)
        raise typer.Exit(2)
    state = json.loads(sp.read_text())

    server_url = server or state["server_url"]
    workdir = workdir or Path(state["workdir"])
    workdir.mkdir(parents=True, exist_ok=True)

    cfg = WorkerConfig(
        name=name,
        server_url=server_url,
        workdir=workdir,
        state_file=sp,
        poll_interval_sec=poll_interval_sec,
        verify_tls=not no_verify,
    )
    client = HttpxWorkerClient(server_url, verify=not no_verify, token=state["worker_token"])
    runner = WorkerRunner(cfg, client)
    typer.echo(f"worker {name} starting against {server_url}")
    runner.run_forever()


@app.command("status")
def status_cmd(
    name: str = typer.Option(..., "--name"),
    state_file: Path = typer.Option(None, "--state-file"),
) -> None:
    sp = _state_path(name, state_file)
    if not sp.exists():
        typer.echo("not initialised", err=True)
        raise typer.Exit(2)
    typer.echo(sp.read_text())
