"""Trust-on-first-use cert pinning helpers.

Used by both ctl and worker to pin the server's TLS cert on first
connection. Each line of ``known_hosts`` looks like::

    re.example.com:8443 sha256:<hex>

with one host per line. Comments (``#``) and blank lines are tolerated.
"""

from __future__ import annotations

import hashlib
from pathlib import Path


class HostKeyMismatch(Exception):
    """Raised when a cert fingerprint differs from the previously pinned one."""

    def __init__(self, host: str, expected: str, actual: str):
        super().__init__(f"host key for {host} changed: expected {expected}, got {actual}")
        self.host = host
        self.expected = expected
        self.actual = actual


def fingerprint_der(cert_der: bytes) -> str:
    return "sha256:" + hashlib.sha256(cert_der).hexdigest()


def load(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        host, _, fp = s.partition(" ")
        if host and fp:
            out[host] = fp
    return out


def _save(path: Path, data: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join(f"{host} {fp}" for host, fp in sorted(data.items()))
    path.write_text(body + ("\n" if body else ""))
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover -- best effort on non-POSIX
        pass


def pin(path: Path, host: str, fp: str) -> None:
    data = load(path)
    data[host] = fp
    _save(path, data)


def check(path: Path, host: str, fp: str) -> bool:
    data = load(path)
    expected = data.get(host)
    if expected is None:
        return False
    if expected != fp:
        raise HostKeyMismatch(host, expected=expected, actual=fp)
    return True


def check_or_pin(path: Path, host: str, fp: str) -> bool:
    """Return True if the host is trusted (existing match or new pin).

    Raises ``HostKeyMismatch`` if a different fingerprint is already on file.
    """
    data = load(path)
    expected = data.get(host)
    if expected is None:
        data[host] = fp
        _save(path, data)
        return True
    if expected != fp:
        raise HostKeyMismatch(host, expected=expected, actual=fp)
    return True
