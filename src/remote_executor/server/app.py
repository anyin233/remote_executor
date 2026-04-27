"""FastAPI application factory and shared dependencies.

The app exposes the v1 API documented in ``docs/plans/2026-04-27-remote-executor-design.md``.
A single SQLite connection is shared across requests (WAL + ``check_same_thread=False``).
"""

from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status

from ..shared import constants
from . import audit, auth, db, workers_repo
from .settings import Settings


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(title="remote-executor", version="0.1.0")

    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.blobs_dir.mkdir(parents=True, exist_ok=True)
    conn = db.connect(settings.db_path)
    db.bootstrap(conn)

    # Ensure the server task-signing keypair exists. It survives restarts;
    # the fingerprint is exposed to workers via the init response and pinned
    # on the worker side after first registration.
    from . import server_keys

    server_keys.ensure(conn)

    app.state.settings = settings
    app.state.conn = conn

    # late import to avoid circular -- routes depend on this module's deps
    from .routes import auth as auth_routes
    from .routes import messages as messages_routes
    from .routes import tasks as tasks_routes
    from .routes import worker_api as worker_api_routes
    from .routes import workers as workers_routes

    app.include_router(auth_routes.router)
    app.include_router(workers_routes.router)
    app.include_router(tasks_routes.router)
    app.include_router(worker_api_routes.router)
    app.include_router(messages_routes.router)

    return app


# --------------------------------------------------------------------------
# Common dependencies
# --------------------------------------------------------------------------


def get_settings(request: Request) -> Settings:
    return request.app.state.settings  # type: ignore[no-any-return]


def get_db(request: Request) -> sqlite3.Connection:
    return request.app.state.conn  # type: ignore[no-any-return]


def request_path_with_query(request: Request) -> str:
    if request.url.query:
        return f"{request.url.path}?{request.url.query}"
    return request.url.path


async def signed_user(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
    x_re_timestamp: Annotated[str | None, Header(alias=constants.HDR_TIMESTAMP)] = None,
    x_re_nonce: Annotated[str | None, Header(alias=constants.HDR_NONCE)] = None,
    x_re_key_fingerprint: Annotated[str | None, Header(alias=constants.HDR_KEY_FP)] = None,
    x_re_signature: Annotated[str | None, Header(alias=constants.HDR_SIG)] = None,
) -> auth.Session:
    """Verify the Bearer session token + the four signature headers."""
    conn = get_db(request)

    if (
        authorization is None
        or not authorization.lower().startswith("bearer ")
        or x_re_timestamp is None
        or x_re_nonce is None
        or x_re_key_fingerprint is None
        or x_re_signature is None
    ):
        audit.log(
            conn,
            actor=None,
            action="signed_request",
            target=request_path_with_query(request),
            metadata={"reason": "missing_headers"},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthenticated")

    session_token = authorization[len("Bearer ") :].strip()

    body = await request.body()
    try:
        ts = int(x_re_timestamp)
    except ValueError:
        raise HTTPException(status_code=401, detail="unauthenticated") from None

    try:
        sess = auth.verify_signed_request(
            conn,
            session_token=session_token,
            method=request.method,
            path=request_path_with_query(request),
            timestamp=ts,
            nonce=x_re_nonce,
            key_fingerprint=x_re_key_fingerprint,
            signature_b64=x_re_signature,
            body=body,
        )
    except auth.AuthError as e:
        audit.log(
            conn,
            actor=None,
            action="signed_request",
            target=request_path_with_query(request),
            key_fingerprint=x_re_key_fingerprint,
            metadata={"reason": e.reason},
        )
        raise HTTPException(status_code=401, detail="unauthenticated") from None

    request.state.session = sess
    request.state.username = _username_for(conn, sess.user_id)
    return sess


def _username_for(conn: sqlite3.Connection, user_id: int) -> str:
    row = conn.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
    return row["username"] if row else f"user:{user_id}"


def worker_token_dep(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
) -> workers_repo.Worker:
    conn = get_db(request)
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="unauthenticated")
    token = authorization[len("Bearer ") :].strip()
    w = workers_repo.lookup_by_token(conn, token)
    if w is None:
        raise HTTPException(status_code=401, detail="unauthenticated")
    return w


SignedUserDep = Annotated[auth.Session, Depends(signed_user)]
WorkerDep = Annotated[workers_repo.Worker, Depends(worker_token_dep)]
DBDep = Annotated[sqlite3.Connection, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings)]
