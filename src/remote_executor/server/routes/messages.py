"""Controller-message inbox routes.

``GET  /v1/messages``           — drain unread for the logged-in user.
``POST /v1/messages/ack``       — mark messages as read.

These ride the same ssh-signed envelope as every other ctl→server call.
"""

from __future__ import annotations

import asyncio
import time

from fastapi import APIRouter, Body, Request

from .. import messages_repo
from ..app import DBDep, SettingsDep, SignedUserDep

router = APIRouter(prefix="/v1", tags=["messages"])


def _serialize(m: messages_repo.Message) -> dict:
    return {
        "id": m.id,
        "kind": m.kind,
        "task_id": m.task_id,
        "worker_name": m.worker_name,
        "error": m.error,
        "payload": m.payload,
        "created_at": m.created_at,
    }


@router.get("/messages")
async def list_messages(
    sess: SignedUserDep,
    conn: DBDep,
    settings: SettingsDep,
    since_id: int = 0,
    include_read: bool = False,
    long_poll: bool = False,
) -> dict:
    if include_read:
        msgs = messages_repo.fetch_all(conn, user_id=sess.user_id, since_id=since_id)
    else:
        msgs = messages_repo.fetch_unread(conn, user_id=sess.user_id, since_id=since_id)

    if msgs or not long_poll:
        return {
            "messages": [_serialize(m) for m in msgs],
            "next_since_id": msgs[-1].id if msgs else since_id,
        }

    # long poll: wait up to settings.log_long_poll_sec for a new message
    deadline = time.monotonic() + settings.log_long_poll_sec
    while time.monotonic() < deadline:
        await asyncio.sleep(settings.log_long_poll_step_sec)
        msgs = messages_repo.fetch_unread(
            conn, user_id=sess.user_id, since_id=since_id
        )
        if msgs:
            break
    return {
        "messages": [_serialize(m) for m in msgs],
        "next_since_id": msgs[-1].id if msgs else since_id,
    }


@router.post("/messages/ack")
def ack_messages(
    sess: SignedUserDep,
    conn: DBDep,
    request: Request,
    body: dict = Body(...),
) -> dict:
    ids = body.get("ids") or []
    if not isinstance(ids, list):
        return {"acked": 0}
    n = messages_repo.ack(conn, user_id=sess.user_id, ids=[int(i) for i in ids])
    # silence unused-arg
    del request
    return {"acked": n}
