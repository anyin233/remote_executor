"""Auth routes: challenge, login, logout."""

from __future__ import annotations

import base64

from fastapi import APIRouter, HTTPException, Request, status

from ...shared import signing
from ...shared.models import (
    AuthChallenge,
    AuthLoginRequest,
    AuthLoginResponse,
)
from .. import audit, users_repo
from .. import auth as authmod
from ..app import DBDep, SettingsDep, SignedUserDep

router = APIRouter(prefix="/v1/auth", tags=["auth"])


@router.post("/challenge", response_model=AuthChallenge)
def challenge(conn: DBDep, settings: SettingsDep) -> AuthChallenge:  # noqa: ARG001
    issued = authmod.issue_challenge(conn)
    return AuthChallenge(challenge=issued.challenge, expires_at=issued.expires_at)


@router.post("/login", response_model=AuthLoginResponse)
def login(req: AuthLoginRequest, conn: DBDep, settings: SettingsDep) -> AuthLoginResponse:
    user = users_repo.get_user(conn, req.username)
    fail = lambda reason: _login_fail(conn, req.username, reason)  # noqa: E731

    if user is None or user.revoked_at is not None:
        raise fail("unknown_user")

    if not authmod.verify_password(req.password, user.password_hash):
        raise fail("bad_password")

    if not authmod.verify_totp(user.totp_secret, req.totp_code):
        raise fail("bad_totp")

    if not authmod.consume_challenge(conn, req.challenge):
        raise fail("bad_challenge")

    # find the pubkey
    row = conn.execute(
        "SELECT alg, pubkey_blob, revoked_at FROM user_pubkeys"
        " WHERE user_id=? AND fingerprint=?",
        (user.id, req.key_fingerprint),
    ).fetchone()
    if row is None:
        raise fail("unknown_fp")
    if row["revoked_at"] is not None:
        raise fail("revoked_fp")

    # verify SSH signature over the raw challenge bytes
    try:
        sig_wire = base64.b64decode(req.challenge_signature_b64, validate=False)
        signing.verify_ssh_wire_signature(
            pubkey_blob=row["pubkey_blob"],
            signature_wire=sig_wire,
            message=req.challenge.encode("utf-8"),
        )
    except (signing.SignatureVerifyError, signing.UnsupportedKeyAlgorithm, ValueError) as e:
        raise fail("bad_sig") from e

    from datetime import timedelta

    token, expires = authmod.issue_session(
        conn,
        user_id=user.id,
        fingerprint=req.key_fingerprint,
        ttl=timedelta(hours=settings.session_ttl_hours),
    )
    audit.log(
        conn,
        actor=f"user:{req.username}",
        action="login",
        target="/v1/auth/login",
        key_fingerprint=req.key_fingerprint,
        metadata={"ok": True},
    )
    return AuthLoginResponse(session_token=token, expires_at=expires)


def _login_fail(conn, username: str, reason: str) -> HTTPException:
    audit.log(
        conn,
        actor=f"user:{username}" if username else None,
        action="login",
        target="/v1/auth/login",
        metadata={"ok": False, "reason": reason},
    )
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthenticated")


@router.post("/logout")
def logout(request: Request, sess: SignedUserDep, conn: DBDep) -> dict:
    # session token came from header; revoke its hash
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr.lower().startswith("bearer "):
        authmod.revoke_session(conn, auth_hdr[len("Bearer ") :].strip())
    audit.log(
        conn,
        actor=getattr(request.state, "username", None),
        action="logout",
        target="/v1/auth/logout",
        key_fingerprint=sess.fingerprint,
    )
    return {"ok": True}
