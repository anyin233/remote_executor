"""Top-level CLI entry point: ``remote-executor server|worker|ctl ...``"""

from __future__ import annotations

import typer

from .ctl.cli import app as ctl_app
from .server.cli import app as server_app
from .worker.cli import app as worker_app

app = typer.Typer(
    name="remote-executor",
    help="Public-relay remote command executor (server / worker / ctl).",
    no_args_is_help=True,
    add_completion=False,
)
app.add_typer(server_app, name="server")
app.add_typer(worker_app, name="worker")
app.add_typer(ctl_app, name="ctl")


if __name__ == "__main__":  # pragma: no cover
    app()
