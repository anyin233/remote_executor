"""Shared test fixtures: app, TestClient, signed-request helper."""

from __future__ import annotations

import base64
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pyotp
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from remote_executor.server import users_repo, workers_repo
from remote_executor.server.app import create_app
from remote_executor.server.settings import Settings
from remote_executor.shared import signing

# --------------------------------------------------------------------------
# Test signer (avoid ssh-agent in tests)
# --------------------------------------------------------------------------


@dataclass
class TestSigner:
    """In-process signer that yields ssh-agent-compatible wire signatures."""

    priv: Ed25519PrivateKey
    pub_blob: bytes

    @classmethod
    def generate(cls) -> TestSigner:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        text = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode()
        blob = base64.b64decode(text.split()[1])
        return cls(priv=priv, pub_blob=blob)

    @property
    def fingerprint(self) -> str:
        return signing.fingerprint_pubkey_blob(self.pub_blob)

    def sign_canonical(self, canonical: bytes) -> str:
        raw = self.priv.sign(canonical)
        wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
        return base64.b64encode(wire).decode()


@dataclass
class UserCtx:
    name: str
    password: str
    totp_secret: str
    user_id: int
    signer: TestSigner
    fingerprint: str
    session_token: str | None = None


def _login(client: TestClient, ctx: UserCtx) -> str:
    # 1) get challenge
    r = client.post("/v1/auth/challenge", json={})
    assert r.status_code == 200, r.text
    ch = r.json()["challenge"]
    # 2) sign challenge
    raw = ctx.signer.priv.sign(ch.encode())
    wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
    sig_b64 = base64.b64encode(wire).decode()
    body = {
        "username": ctx.name,
        "password": ctx.password,
        "totp_code": pyotp.TOTP(ctx.totp_secret).now(),
        "challenge": ch,
        "challenge_signature_b64": sig_b64,
        "key_fingerprint": ctx.fingerprint,
    }
    r = client.post("/v1/auth/login", json=body)
    assert r.status_code == 200, r.text
    return r.json()["session_token"]


def signed_request(
    client: TestClient,
    method: str,
    path: str,
    *,
    user: UserCtx,
    body: Any | None = None,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    """Send a signed ctl→server request via TestClient."""
    import json as _json

    if user.session_token is None:
        user.session_token = _login(client, user)

    body_bytes: bytes
    headers: dict[str, str] = dict(extra_headers or {})
    if body is None:
        body_bytes = b""
    elif isinstance(body, (bytes, bytearray)):
        body_bytes = bytes(body)
    else:
        body_bytes = _json.dumps(body, separators=(",", ":")).encode()
        headers.setdefault("content-type", "application/json")

    ts = int(time.time())
    nonce = secrets.token_urlsafe(16)
    canonical = signing.canonical_string(method, path, ts, nonce, body_bytes)
    sig = user.signer.sign_canonical(canonical)

    headers.update(
        {
            "Authorization": f"Bearer {user.session_token}",
            "X-RE-Timestamp": str(ts),
            "X-RE-Nonce": nonce,
            "X-RE-Key-Fingerprint": user.fingerprint,
            "X-RE-Signature": sig,
        }
    )

    return client.request(method, path, content=body_bytes, headers=headers)


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        log_long_poll_sec=0.5,
        log_long_poll_step_sec=0.05,
    )


@pytest.fixture
def app(settings: Settings):
    app = create_app(settings)
    yield app
    app.state.conn.close()


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


@pytest.fixture
def user(app) -> UserCtx:
    conn = app.state.conn
    signer = TestSigner.generate()
    pw = "hunter2-strong"
    uid, totp_secret, _codes = users_repo.create_user(conn, username="alice", password=pw)
    fp = users_repo.add_pubkey(conn, user_id=uid, pubkey_blob=signer.pub_blob, label="laptop")
    return UserCtx(
        name="alice",
        password=pw,
        totp_secret=totp_secret,
        user_id=uid,
        signer=signer,
        fingerprint=fp,
    )


@pytest.fixture
def worker_token(app) -> tuple[str, str]:
    """Register a worker named ``lab-w1`` and return (worker_name, token)."""
    conn = app.state.conn
    code = workers_repo.create_or_replace_register_code(conn, "lab-w1", ttl_sec=600)
    token, _wid = workers_repo.finalize_register(
        conn, name="lab-w1", register_code=code
    )
    return "lab-w1", token


@pytest.fixture
def seed_worker_state(app):
    """Return a function that writes ``state.json`` with the live server pubkey
    so the runner's task-signature verification finds it."""
    from remote_executor.server import server_keys

    def _seed(state_file: Path, *, name: str, server_url: str = "http://_") -> None:
        conn = app.state.conn
        pub = server_keys.get_public_blob(conn)
        fp = server_keys.fingerprint(conn)
        state_file.parent.mkdir(parents=True, exist_ok=True)
        import json as _json

        state_file.write_text(
            _json.dumps(
                {
                    "name": name,
                    "server_url": server_url,
                    "server_pubkey_b64": base64.b64encode(pub).decode(),
                    "server_key_fingerprint": fp,
                },
                indent=2,
                sort_keys=True,
            )
        )

    return _seed
