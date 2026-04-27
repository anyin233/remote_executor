"""HTTP client wrapper for the worker side of the protocol.

We isolate this in its own module so tests can swap it for an in-process
``TestClient``-backed adapter that speaks the same methods.
"""

from __future__ import annotations

from typing import Protocol

import httpx

from ..shared.models import (
    Artifact,
    LogChunk,
    LogStream,
    WorkerFinish,
    WorkerInitRequest,
    WorkerInitResponse,
    WorkerPollRequest,
    WorkerPollResponse,
    WorkerStatus,
)


class WorkerClient(Protocol):
    def init(self, *, name: str, register_code: str) -> WorkerInitResponse: ...
    def poll(self, status: WorkerStatus, current_task_id: str | None) -> WorkerPollResponse: ...
    def log(self, task_id: str, seq: int, stream: LogStream, data: bytes) -> None: ...
    def upload_blob(self, task_id: str, rel_path: str, data: bytes, sha256: str) -> None: ...
    def finish(
        self,
        task_id: str,
        *,
        exit_code: int | None,
        final_pwd: str | None,
        artifacts: list[Artifact],
        error: str | None,
    ) -> None: ...


class HttpxWorkerClient:
    """Production client backed by httpx."""

    def __init__(self, base_url: str, *, verify: bool | str = True, token: str | None = None):
        self._base = base_url.rstrip("/")
        self._token = token
        self._http = httpx.Client(timeout=httpx.Timeout(60.0), verify=verify)

    def set_token(self, token: str) -> None:
        self._token = token

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"} if self._token else {}

    def init(
        self, *, name: str, register_code: str, client_pubkey_b64: str | None = None
    ) -> WorkerInitResponse:
        r = self._http.post(
            f"{self._base}/v1/worker/init",
            json=WorkerInitRequest(
                name=name,
                register_code=register_code,
                client_pubkey_b64=client_pubkey_b64,
            ).model_dump(),
        )
        r.raise_for_status()
        return WorkerInitResponse.model_validate(r.json())

    def poll(self, status: WorkerStatus, current_task_id: str | None) -> WorkerPollResponse:
        r = self._http.post(
            f"{self._base}/v1/worker/poll",
            headers=self._auth_headers(),
            json=WorkerPollRequest(status=status, current_task_id=current_task_id).model_dump(),
        )
        r.raise_for_status()
        return WorkerPollResponse.model_validate(r.json())

    def log(self, task_id: str, seq: int, stream: LogStream, data: bytes) -> None:
        import base64

        chunk = LogChunk(
            task_id=task_id, seq=seq, stream=stream, data_b64=base64.b64encode(data).decode()
        )
        r = self._http.post(
            f"{self._base}/v1/worker/log", headers=self._auth_headers(), json=chunk.model_dump()
        )
        r.raise_for_status()

    def upload_blob(self, task_id: str, rel_path: str, data: bytes, sha256: str) -> None:
        files = {"file": (rel_path.split("/")[-1] or "blob", data, "application/octet-stream")}
        r = self._http.post(
            f"{self._base}/v1/worker/blob",
            headers=self._auth_headers(),
            data={"task_id": task_id, "path": rel_path, "sha256": sha256},
            files=files,
        )
        r.raise_for_status()

    def finish(
        self,
        task_id: str,
        *,
        exit_code: int | None,
        final_pwd: str | None,
        artifacts: list[Artifact],
        error: str | None,
    ) -> None:
        body = WorkerFinish(
            task_id=task_id,
            exit_code=exit_code,
            final_pwd=final_pwd,
            artifacts=artifacts,
            error=error,
        )
        r = self._http.post(
            f"{self._base}/v1/worker/finish",
            headers=self._auth_headers(),
            json=body.model_dump(),
        )
        r.raise_for_status()
