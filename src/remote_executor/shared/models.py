"""Pydantic v2 models shared across server / worker / ctl.

These mirror the design document §4 (task model) and §5 (protocol).
Keep models small, JSON-friendly, and free of behaviour beyond validation.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import constants

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


# --------------------------------------------------------------------------
# Enums
# --------------------------------------------------------------------------


class TaskState(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    CANCELLING = "CANCELLING"
    CANCELLED = "CANCELLED"


class TaskKind(str, Enum):
    command = "command"
    script = "script"
    fetch = "fetch"  # collect-only, used by ctl fetch


class WorkerStatus(str, Enum):
    IDLE = "IDLE"
    BUSY = "BUSY"


class LogStream(str, Enum):
    stdout = "stdout"
    stderr = "stderr"


# --------------------------------------------------------------------------
# Task model
# --------------------------------------------------------------------------


class TaskLimits(BaseModel):
    """Per-task resource limits. Defaults match design §4.1."""

    model_config = ConfigDict(extra="forbid")

    max_total_size_bytes: Annotated[int, Field(gt=0)] = constants.DEFAULT_MAX_TOTAL_SIZE_BYTES
    max_files: Annotated[int, Field(gt=0)] = constants.DEFAULT_MAX_FILES
    timeout_sec: int | None = Field(default=None, ge=1)


class Artifact(BaseModel):
    """A collected file artifact."""

    model_config = ConfigDict(extra="forbid")

    path: str
    size: int = Field(ge=0)
    sha256: str

    @field_validator("sha256")
    @classmethod
    def _hex64(cls, v: str) -> str:
        if not _HEX64.match(v):
            raise ValueError("sha256 must be 64 lowercase hex chars")
        return v.lower()


class Task(BaseModel):
    """Server-authoritative task record (design §4.1)."""

    model_config = ConfigDict(extra="forbid")

    task_id: str
    worker_name: str
    submitter: str
    kind: TaskKind
    payload: str
    collect: list[str] = Field(default_factory=list)
    limits: TaskLimits = Field(default_factory=TaskLimits)
    state: TaskState = TaskState.QUEUED
    submitted_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    exit_code: int | None = None
    final_pwd: str | None = None
    artifacts: list[Artifact] = Field(default_factory=list)
    error: str | None = None
    fetch_path: str | None = None  # only for kind="fetch"
    worker_seq: int = 0  # per-worker monotonic command id; signed and verified


class TaskSubmit(BaseModel):
    """ctl -> server submit body."""

    model_config = ConfigDict(extra="forbid")

    worker_name: str
    kind: TaskKind
    payload: str
    collect: list[str] = Field(default_factory=list)
    limits: TaskLimits = Field(default_factory=TaskLimits)
    fetch_path: str | None = None


# --------------------------------------------------------------------------
# Worker protocol
# --------------------------------------------------------------------------


class WorkerInitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    register_code: str
    name: str
    # Worker-generated public key (SSH wire format, base64). Identifies this
    # worker installation; reserved for future worker→server message signing.
    client_pubkey_b64: str | None = None


class WorkerInitResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    worker_token: str
    worker_id: int
    # Server's task-signing public key (SSH wire format, base64). Worker must
    # save this and verify every assigned task against it.
    server_pubkey_b64: str
    server_key_fingerprint: str


class WorkerPollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: WorkerStatus
    current_task_id: str | None = None


class SignedTask(BaseModel):
    """A :class:`Task` carrying a signature from the server's task-signing key.

    The worker MUST verify ``signature_b64`` against ``task`` using the
    server pubkey it stored at ``init`` time, before executing ``task.payload``.
    """

    model_config = ConfigDict(extra="forbid")

    task: Task
    signature_b64: str
    server_key_fingerprint: str


class WorkerPollResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: SignedTask | None = None
    cancel_task_id: str | None = None


class LogChunk(BaseModel):
    """Worker log increment (design §5.3)."""

    model_config = ConfigDict(extra="forbid")

    task_id: str
    seq: int = Field(ge=0)
    stream: LogStream
    data_b64: str


class WorkerFinish(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str
    exit_code: int | None
    final_pwd: str | None
    artifacts: list[Artifact] = Field(default_factory=list)
    error: str | None = None


# --------------------------------------------------------------------------
# Auth / signature
# --------------------------------------------------------------------------


class SignatureHeaders(BaseModel):
    """The four signature headers attached to every business ctl->server request."""

    model_config = ConfigDict(extra="forbid")

    timestamp: int
    nonce: str
    key_fingerprint: str
    signature: str

    def to_headers(self) -> dict[str, str]:
        return {
            constants.HDR_TIMESTAMP: str(self.timestamp),
            constants.HDR_NONCE: self.nonce,
            constants.HDR_KEY_FP: self.key_fingerprint,
            constants.HDR_SIG: self.signature,
        }

    @classmethod
    def from_headers(cls, headers: dict[str, str]) -> SignatureHeaders:
        # case-insensitive lookup helper
        lookup = {k.lower(): v for k, v in headers.items()}

        def _g(name: str) -> str:
            v = lookup.get(name.lower())
            if v is None:
                raise ValueError(f"missing header: {name}")
            return v

        return cls(
            timestamp=int(_g(constants.HDR_TIMESTAMP)),
            nonce=_g(constants.HDR_NONCE),
            key_fingerprint=_g(constants.HDR_KEY_FP),
            signature=_g(constants.HDR_SIG),
        )


class AuthChallenge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge: str
    expires_at: datetime


class AuthLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    password: str
    totp_code: str
    challenge: str
    challenge_signature_b64: str
    key_fingerprint: str


class AuthLoginResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_token: str
    expires_at: datetime
