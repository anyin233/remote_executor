"""Top-level CLI entry point. Sub-commands are wired in later phases."""

from __future__ import annotations

import typer

app = typer.Typer(
    name="remote-executor",
    help="Public-relay remote command executor (server / worker / ctl).",
    no_args_is_help=True,
    add_completion=False,
)


@app.callback()
def _root() -> None:
    """remote-executor — see sub-command help."""


if __name__ == "__main__":  # pragma: no cover
    app()
