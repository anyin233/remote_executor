"""Controller-facing task routes: submit / get / cancel / log tail / artifacts."""

from __future__ import annotations

import asyncio
import base64
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from ...shared.models import LogStream, Task, TaskSubmit
from .. import audit, messages_repo, storage, tasks_repo, workers_repo
from ..app import DBDep, SettingsDep, SignedUserDep

router = APIRouter(prefix="/v1", tags=["tasks"])


@router.post("/tasks", response_model=Task)
def submit_task(
    body: TaskSubmit,
    sess: SignedUserDep,
    conn: DBDep,
    request: Request,
) -> Task:
    if workers_repo.lookup_by_name(conn, body.worker_name) is None:
        raise HTTPException(status_code=404, detail="unknown worker")

    tid = tasks_repo.new_task_id()
    t = tasks_repo.insert_task(
        conn,
        task_id=tid,
        worker_name=body.worker_name,
        submitter=getattr(request.state, "username", None) or f"user:{sess.user_id}",
        kind=body.kind,
        payload=body.payload,
        collect=body.collect,
        limits=body.limits,
        fetch_path=body.fetch_path,
    )
    audit.log(
        conn,
        actor=getattr(request.state, "username", None),
        action="submit",
        target=tid,
        key_fingerprint=sess.fingerprint,
        metadata={"worker": body.worker_name, "kind": body.kind.value},
    )
    return t


@router.get("/tasks/{task_id}", response_model=Task)
def get_task(task_id: str, sess: SignedUserDep, conn: DBDep) -> Task:  # noqa: ARG001
    t = tasks_repo.get_task(conn, task_id)
    if t is None:
        raise HTTPException(status_code=404, detail="unknown task")
    tasks_repo.touch_access(conn, task_id)
    return t


@router.post("/tasks/{task_id}/cancel", response_model=Task)
def cancel_task(
    task_id: str,
    sess: SignedUserDep,
    conn: DBDep,
    request: Request,
) -> Task:
    t = tasks_repo.get_task(conn, task_id)
    if t is None:
        raise HTTPException(status_code=404, detail="unknown task")
    new = tasks_repo.request_cancel(conn, task_id)
    audit.log(
        conn,
        actor=getattr(request.state, "username", None),
        action="cancel",
        target=task_id,
        key_fingerprint=sess.fingerprint,
    )
    # Also push a message if the cancel landed in a terminal state
    # straight away (i.e. the task was still QUEUED).
    if tasks_repo.is_terminal(new.state):
        submitter_id = messages_repo.lookup_user_id_by_name(conn, new.submitter)
        if submitter_id is not None:
            messages_repo.enqueue(
                conn,
                user_id=submitter_id,
                kind="task_state",
                task_id=task_id,
                worker_name=new.worker_name,
                error=new.error,
                payload={
                    "state": new.state.value,
                    "task_payload": new.payload,
                    "worker_seq": new.worker_seq,
                },
            )
    return new


@router.get("/tasks/{task_id}/log")
async def tail_log(
    task_id: str,
    sess: SignedUserDep,  # noqa: ARG001
    conn: DBDep,
    settings: SettingsDep,
    since_seq: int = 0,
    stream: str = "stdout",
) -> dict:
    if stream not in ("stdout", "stderr"):
        raise HTTPException(status_code=422, detail="bad stream")
    if tasks_repo.get_task(conn, task_id) is None:
        raise HTTPException(status_code=404, detail="unknown task")

    deadline = time.monotonic() + settings.log_long_poll_sec
    while True:
        data, seq = storage.read_log_slice(
            settings.blobs_dir, task_id, LogStream(stream), since_seq
        )
        if data:
            return {
                "stream": stream,
                "seq": seq,
                "data_b64": base64.b64encode(data).decode(),
                "eof": _is_log_eof(conn, task_id),
            }
        if time.monotonic() >= deadline:
            return {
                "stream": stream,
                "seq": seq,
                "data_b64": "",
                "eof": _is_log_eof(conn, task_id),
            }
        await asyncio.sleep(settings.log_long_poll_step_sec)


def _is_log_eof(conn, task_id: str) -> bool:
    t = tasks_repo.get_task(conn, task_id)
    if t is None:
        return True
    return tasks_repo.is_terminal(t.state)


@router.get("/tasks/{task_id}/artifacts/{name:path}")
def download_artifact(
    task_id: str,
    name: str,
    sess: SignedUserDep,  # noqa: ARG001
    conn: DBDep,
    settings: SettingsDep,
):
    t = tasks_repo.get_task(conn, task_id)
    if t is None:
        raise HTTPException(status_code=404, detail="unknown task")
    art_path = storage.artifacts_dir(settings.blobs_dir, task_id) / name
    if not art_path.exists() or not art_path.is_file():
        raise HTTPException(status_code=404, detail="unknown artifact")
    tasks_repo.touch_access(conn, task_id)
    return FileResponse(art_path, media_type="application/octet-stream", filename=name)
