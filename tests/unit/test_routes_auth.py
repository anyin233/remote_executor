"""Auth route integration tests."""

from __future__ import annotations

import base64

import pyotp

from remote_executor.shared import signing
from tests.unit.conftest import signed_request  # type: ignore[import-not-found]


def test_challenge_returns_string(client) -> None:
    r = client.post("/v1/auth/challenge", json={})
    assert r.status_code == 200
    j = r.json()
    assert "challenge" in j
    assert "expires_at" in j


def test_login_happy_path_then_signed_request(client, user) -> None:
    r = client.post("/v1/auth/challenge", json={})
    ch = r.json()["challenge"]
    raw = user.signer.priv.sign(ch.encode())
    wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
    body = {
        "username": user.name,
        "password": user.password,
        "totp_code": pyotp.TOTP(user.totp_secret).now(),
        "challenge": ch,
        "challenge_signature_b64": base64.b64encode(wire).decode(),
        "key_fingerprint": user.fingerprint,
    }
    r = client.post("/v1/auth/login", json=body)
    assert r.status_code == 200, r.text
    user.session_token = r.json()["session_token"]

    # then GET /v1/workers (signed)
    r2 = signed_request(client, "GET", "/v1/workers", user=user)
    assert r2.status_code == 200
    assert r2.json() == []


def test_login_bad_password(client, user) -> None:
    r = client.post("/v1/auth/challenge", json={})
    ch = r.json()["challenge"]
    raw = user.signer.priv.sign(ch.encode())
    wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
    body = {
        "username": user.name,
        "password": "WRONG",
        "totp_code": pyotp.TOTP(user.totp_secret).now(),
        "challenge": ch,
        "challenge_signature_b64": base64.b64encode(wire).decode(),
        "key_fingerprint": user.fingerprint,
    }
    r = client.post("/v1/auth/login", json=body)
    assert r.status_code == 401


def test_login_bad_totp(client, user) -> None:
    r = client.post("/v1/auth/challenge", json={})
    ch = r.json()["challenge"]
    raw = user.signer.priv.sign(ch.encode())
    wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
    body = {
        "username": user.name,
        "password": user.password,
        "totp_code": "000000",
        "challenge": ch,
        "challenge_signature_b64": base64.b64encode(wire).decode(),
        "key_fingerprint": user.fingerprint,
    }
    r = client.post("/v1/auth/login", json=body)
    assert r.status_code == 401


def test_login_bad_signature(client, user) -> None:
    r = client.post("/v1/auth/challenge", json={})
    ch = r.json()["challenge"]
    # sign WRONG bytes
    raw = user.signer.priv.sign(b"DIFFERENT")
    wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
    body = {
        "username": user.name,
        "password": user.password,
        "totp_code": pyotp.TOTP(user.totp_secret).now(),
        "challenge": ch,
        "challenge_signature_b64": base64.b64encode(wire).decode(),
        "key_fingerprint": user.fingerprint,
    }
    r = client.post("/v1/auth/login", json=body)
    assert r.status_code == 401


def test_signed_request_missing_headers(client, user) -> None:
    # establish session first
    user.session_token = signed_request(client, "GET", "/v1/workers", user=user).request.headers[
        "Authorization"
    ].split()[1]
    # then call without sig headers
    r = client.get(
        "/v1/workers",
        headers={"Authorization": f"Bearer {user.session_token}"},
    )
    assert r.status_code == 401


def test_replayed_request_rejected(client, user) -> None:
    import secrets
    import time

    # log in
    if user.session_token is None:
        user.session_token = signed_request(client, "GET", "/v1/workers", user=user).request.headers[
            "Authorization"
        ].split()[1]

    ts = int(time.time())
    nonce = secrets.token_urlsafe(16)
    canonical = signing.canonical_string("GET", "/v1/workers", ts, nonce, b"")
    sig = user.signer.sign_canonical(canonical)
    headers = {
        "Authorization": f"Bearer {user.session_token}",
        "X-RE-Timestamp": str(ts),
        "X-RE-Nonce": nonce,
        "X-RE-Key-Fingerprint": user.fingerprint,
        "X-RE-Signature": sig,
    }
    r1 = client.get("/v1/workers", headers=headers)
    assert r1.status_code == 200
    r2 = client.get("/v1/workers", headers=headers)
    assert r2.status_code == 401


def test_clock_skew_rejected(client, user) -> None:
    import secrets

    # need to be logged in first; do a normal call to populate session_token
    signed_request(client, "GET", "/v1/workers", user=user)
    ts = 1  # way in the past
    nonce = secrets.token_urlsafe(16)
    canonical = signing.canonical_string("GET", "/v1/workers", ts, nonce, b"")
    sig = user.signer.sign_canonical(canonical)
    headers = {
        "Authorization": f"Bearer {user.session_token}",
        "X-RE-Timestamp": str(ts),
        "X-RE-Nonce": nonce,
        "X-RE-Key-Fingerprint": user.fingerprint,
        "X-RE-Signature": sig,
    }
    r = client.get("/v1/workers", headers=headers)
    assert r.status_code == 401


def test_logout_revokes_session(client, user) -> None:
    r = signed_request(client, "POST", "/v1/auth/logout", user=user, body={})
    assert r.status_code == 200
    # now reuse should be rejected (same session token); we can't easily reuse
    # the token because the helper auto-refreshes, so call directly with the
    # token we have:
    import secrets
    import time

    ts = int(time.time())
    nonce = secrets.token_urlsafe(16)
    canonical = signing.canonical_string("GET", "/v1/workers", ts, nonce, b"")
    sig = user.signer.sign_canonical(canonical)
    r2 = client.get(
        "/v1/workers",
        headers={
            "Authorization": f"Bearer {user.session_token}",
            "X-RE-Timestamp": str(ts),
            "X-RE-Nonce": nonce,
            "X-RE-Key-Fingerprint": user.fingerprint,
            "X-RE-Signature": sig,
        },
    )
    assert r2.status_code == 401
