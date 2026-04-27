"""Persistent working-directory tracking for a worker.

The worker wraps every shell command so the wrapper prints
``__RE_PWD__:<path>`` to stdout right before exiting. We then:

* parse the marker out of the stdout tail,
* update the in-memory + on-disk pwd,
* strip the marker from the bytes the user sees.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..shared import constants


def _bash_single_quote(s: str) -> str:
    """Always-quoted bash single-quote escape: ``'a'\\''b'`` for ``a'b``."""
    return "'" + s.replace("'", "'\\''") + "'"


def extract_pwd_marker(stdout: bytes) -> tuple[str | None, bytes]:
    """Find ``__RE_PWD__:<path>`` near the end of ``stdout``.

    The marker is only honoured when nothing follows it but trailing
    whitespace; the wrapper guarantees this layout. Returns the stripped
    bytes (no marker line, no trailing whitespace after stripping the
    marker) and the captured path (or ``None``).
    """
    # search from the end for "__RE_PWD__:" on a line by itself, allowing
    # only whitespace afterwards.
    rstripped = stdout.rstrip()
    if not rstripped:
        return None, stdout
    # last newline before potential marker line
    nl = rstripped.rfind(b"\n")
    last_line = rstripped[nl + 1 :] if nl >= 0 else rstripped
    prefix = constants.PWD_MARKER_PREFIX.encode()
    if not last_line.startswith(prefix):
        return None, stdout
    pwd = last_line[len(prefix) :].decode("utf-8", errors="replace")
    # strip from original buffer: keep everything up to and incl. preceding newline
    if nl >= 0:
        stripped = rstripped[: nl + 1]  # keep trailing newline of preceding line
    else:
        stripped = b""
    return pwd, stripped


def wrap_payload_command(payload: str, pwd: str) -> str:
    """Return the bash ``-c`` argument that runs ``payload`` after ``cd pwd``,
    then prints the PWD marker. The wrapper preserves the exit code of the
    user's command."""
    quoted_pwd = _bash_single_quote(pwd)
    marker_prefix = constants.PWD_MARKER_PREFIX
    # NB: ``cd`` in the user payload must persist for the trailing pwd marker,
    # so we evaluate the payload *inline* in the wrapper shell rather than in a
    # subshell ``( ... )``. Newlines separate the cd, the payload, the
    # exit-code capture, the marker print, and the explicit exit.
    return (
        f"cd {quoted_pwd} || exit 1\n"
        f"{payload}\n"
        f"rc=$?\n"
        f"printf '\\n{marker_prefix}%s\\n' \"$(pwd)\"\n"
        f"exit $rc\n"
    )


# --------------------------------------------------------------------------
# state.json persistence
# --------------------------------------------------------------------------


def load_state(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True))
    tmp.replace(path)
