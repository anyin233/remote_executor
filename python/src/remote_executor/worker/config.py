"""Worker configuration object."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class WorkerConfig:
    name: str
    server_url: str
    workdir: Path
    state_file: Path
    poll_interval_sec: float = 3.0
    log_flush_sec: float = 2.0
    log_flush_bytes: int = 64 * 1024
    sigterm_grace_sec: float = 10.0
    verify_tls: bool | str = True  # bool or path to CA bundle
