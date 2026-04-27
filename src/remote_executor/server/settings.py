"""Server runtime settings (a single immutable object). Loaded from TOML or
constructed directly in tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..shared import constants


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    public_url: str = "http://127.0.0.1:8000"
    bind_host: str = "0.0.0.0"
    bind_port: int = 8000
    session_ttl_hours: int = constants.SESSION_TTL_HOURS_DEFAULT
    totp_issuer: str = "RemoteExecutor"
    worker_register_code_ttl_sec: int = constants.WORKER_REGISTER_CODE_TTL_SEC
    soft_quota_bytes: int = constants.DEFAULT_SOFT_QUOTA_BYTES
    default_ttl_days: int = constants.DEFAULT_TTL_DAYS
    hard_min_free_pct: int = constants.DEFAULT_HARD_MIN_FREE_PCT
    log_long_poll_sec: float = 25.0   # cap for ctl tail long-poll
    log_long_poll_step_sec: float = 0.5  # internal poll step

    @property
    def db_path(self) -> Path:
        return self.data_dir / "re.sqlite"

    @property
    def blobs_dir(self) -> Path:
        return self.data_dir / "blobs"
