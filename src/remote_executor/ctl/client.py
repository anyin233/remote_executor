"""ctl HTTP client.

Wraps an underlying ``httpx.Client`` (so tests can substitute an ASGI transport)
and adds the four signature headers + Bearer token to every business request.
"""

from __future__ import annotations

import base64
import secrets
import time
from typing import Any

import httpx

from ..shared import constants, signing
from ..shared.models import (
    AuthChallenge,
    AuthLoginResponse,
    Task,
    TaskKind,
    TaskLimits,
    TaskSubmit,
)
from .signer import Signer


class CtlError(Exception):
    """Generic ctl-side error (HTTP failure / unexpected response)."""


class CtlClient:
    def __init__(
        self,
        base_url: str,
        signer: Signer,
        *,
        session_token: str | None = None,
        http: Any | None = None,
        verify: bool | str = True,
        timeout: float = 60.0,
    ) -> None:
        """``http`` is an injectable client that supports ``post(url, json=...)``,
        ``request(method, url, content=..., headers=...)`` returning an
        ``httpx.Response``-shaped object. By default a fresh
        ``httpx.Client(verify=verify, timeout=timeout)`` is used. Tests pass
        ``fastapi.testclient.TestClient(app)``."""
        self._base = base_url.rstrip("/")
        self._signer = signer
        self._session_token = session_token
        if http is None:
            http = httpx.Client(timeout=timeout, verify=verify)
            self._owns_http = True
        else:
            self._owns_http = False
        self._http = http

    # ------------------------------------------------------------------
    # Session
    # ------------------------------------------------------------------

    @property
    def session_token(self) -> str | None:
        return self._session_token

    def login(self, username: str, password: str, totp_code: str) -> AuthLoginResponse:
        """Run the full §7.2 login: challenge → signature → password+TOTP."""
        r = self._http.post(f"{self._base}/v1/auth/challenge", json={})
        r.raise_for_status()
        ch = AuthChallenge.model_validate(r.json())

        sig_wire = self._signer.sign(ch.challenge.encode())
        body = {
            "username": username,
            "password": password,
            "totp_code": totp_code,
            "challenge": ch.challenge,
            "challenge_signature_b64": base64.b64encode(sig_wire).decode(),
            "key_fingerprint": self._signer.fingerprint,
        }
        r = self._http.post(f"{self._base}/v1/auth/login", json=body)
        if r.status_code != 200:
            raise CtlError(f"login failed: {r.status_code} {r.text}")
        resp = AuthLoginResponse.model_validate(r.json())
        self._session_token = resp.session_token
        return resp

    def logout(self) -> None:
        self._signed("POST", "/v1/auth/logout", body={})
        self._session_token = None

    # ------------------------------------------------------------------
    # Workers / tasks
    # ------------------------------------------------------------------

    def list_workers(self) -> list[dict]:
        return self._signed("GET", "/v1/workers").json()

    def submit(
        self,
        worker_name: str,
        *,
        kind: TaskKind = TaskKind.command,
        payload: str,
        collect: list[str] | None = None,
        limits: TaskLimits | None = None,
    ) -> Task:
        sub = TaskSubmit(
            worker_name=worker_name,
            kind=kind,
            payload=payload,
            collect=collect or [],
            limits=limits or TaskLimits(),
        )
        r = self._signed("POST", "/v1/tasks", body=sub.model_dump())
        return Task.model_validate(r.json())

    def get_task(self, task_id: str) -> Task:
        r = self._signed("GET", f"/v1/tasks/{task_id}")
        return Task.model_validate(r.json())

    def cancel_task(self, task_id: str) -> Task:
        r = self._signed("POST", f"/v1/tasks/{task_id}/cancel", body={})
        return Task.model_validate(r.json())

    def tail_log(self, task_id: str, *, since_seq: int = 0, stream: str = "stdout") -> dict:
        r = self._signed(
            "GET", f"/v1/tasks/{task_id}/log?since_seq={since_seq}&stream={stream}"
        )
        return r.json()

    def download_artifact(self, task_id: str, name: str) -> bytes:
        r = self._signed("GET", f"/v1/tasks/{task_id}/artifacts/{name}")
        return r.content

    def fetch(self, worker_name: str, *, path: str, glob: str) -> Task:
        r = self._signed(
            "POST",
            f"/v1/workers/{worker_name}/fetch",
            body={"path": path, "glob": glob},
        )
        return Task.model_validate(r.json())

    # ------------------------------------------------------------------
    # Controller-message inbox
    # ------------------------------------------------------------------

    def fetch_messages(
        self,
        *,
        since_id: int = 0,
        include_read: bool = False,
        long_poll: bool = False,
    ) -> dict:
        q = f"?since_id={since_id}&include_read={'true' if include_read else 'false'}&long_poll={'true' if long_poll else 'false'}"
        r = self._signed("GET", f"/v1/messages{q}")
        return r.json()

    def ack_messages(self, ids: list[int]) -> int:
        r = self._signed("POST", "/v1/messages/ack", body={"ids": list(ids)})
        return int(r.json().get("acked", 0))

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _signed(self, method: str, path: str, *, body: Any | None = None) -> httpx.Response:
        if self._session_token is None:
            raise CtlError("not logged in")

        import json as _json

        if body is None:
            body_bytes = b""
        elif isinstance(body, (bytes, bytearray)):
            body_bytes = bytes(body)
        else:
            body_bytes = _json.dumps(body, separators=(",", ":")).encode()

        ts = int(time.time())
        nonce = secrets.token_urlsafe(16)
        canonical = signing.canonical_string(method, path, ts, nonce, body_bytes)
        sig_wire = self._signer.sign(canonical)
        sig_b64 = base64.b64encode(sig_wire).decode()

        headers = {
            "Authorization": f"Bearer {self._session_token}",
            constants.HDR_TIMESTAMP: str(ts),
            constants.HDR_NONCE: nonce,
            constants.HDR_KEY_FP: self._signer.fingerprint,
            constants.HDR_SIG: sig_b64,
        }
        if body_bytes and isinstance(body, (dict, list)):
            headers["Content-Type"] = "application/json"
        r = self._http.request(
            method, f"{self._base}{path}", content=body_bytes, headers=headers
        )
        if r.status_code >= 400:
            raise CtlError(f"{method} {path}: {r.status_code} {r.text}")
        return r

    # ------------------------------------------------------------------

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> CtlClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
