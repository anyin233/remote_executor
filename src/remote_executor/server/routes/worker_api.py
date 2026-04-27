"""Worker-facing routes: init / poll / log / finish / blob."""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone

from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from ...shared.models import (
    Artifact,
    LogChunk,
    LogStream,
    TaskState,
    WorkerFinish,
    WorkerInitRequest,
    WorkerInitResponse,
    WorkerPollRequest,
    WorkerPollResponse,
    WorkerStatus,
)
from .. import storage, tasks_repo, workers_repo
from ..app import DBDep, SettingsDep, WorkerDep

router = APIRouter(prefix="/v1/worker", tags=["worker"])


@router.post("/init", response_model=WorkerInitResponse)
def init_worker(req: WorkerInitRequest, conn: DBDep) -> WorkerInitResponse:
    try:
        token, wid = workers_repo.finalize_register(
            conn, name=req.name, register_code=req.register_code
        )
    except workers_repo.InvalidRegisterCode as e:
        raise HTTPException(status_code=401, detail=str(e)) from e
    return WorkerInitResponse(worker_token=token, worker_id=wid)


@router.post("/poll", response_model=WorkerPollResponse)
def poll(req: WorkerPollRequest, w: WorkerDep, conn: DBDep) -> WorkerPollResponse:
    workers_repo.update_status(
        conn,
        name=w.name,
        status=req.status.value,
        current_task_id=req.current_task_id,
    )

    # Already running a task? check for cancel signal.
    if req.current_task_id:
        t = tasks_repo.get_task(conn, req.current_task_id)
        if t is None:
            return WorkerPollResponse(task=None, cancel_task_id=None)
        if tasks_repo.consume_cancel_signal(conn, t.task_id):
            return WorkerPollResponse(task=None, cancel_task_id=t.task_id)
        return WorkerPollResponse(task=None, cancel_task_id=None)

    # Otherwise pull next queued task and atomically transition to RUNNING.
    if req.status != WorkerStatus.IDLE:
        return WorkerPollResponse(task=None, cancel_task_id=None)
    nxt = tasks_repo.next_queued_for_worker(conn, w.name)
    if nxt is None:
        return WorkerPollResponse(task=None, cancel_task_id=None)
    started = datetime.now(timezone.utc)
    t = tasks_repo.transition(conn, nxt.task_id, TaskState.RUNNING, started_at=started)
    return WorkerPollResponse(task=t, cancel_task_id=None)


@router.post("/log")
def upload_log(req: LogChunk, w: WorkerDep, conn: DBDep, settings: SettingsDep) -> dict:
    t = tasks_repo.get_task(conn, req.task_id)
    if t is None:
        raise HTTPException(status_code=404, detail="unknown task")
    if t.worker_name != w.name:
        raise HTTPException(status_code=403, detail="task not owned by worker")
    data = base64.b64decode(req.data_b64) if req.data_b64 else b""
    if data:
        storage.append_log(settings.blobs_dir, req.task_id, LogStream(req.stream), data)
    return {"ok": True}


@router.post("/finish")
def finish_task(req: WorkerFinish, w: WorkerDep, conn: DBDep) -> dict:
    t = tasks_repo.get_task(conn, req.task_id)
    if t is None:
        raise HTTPException(status_code=404, detail="unknown task")
    if t.worker_name != w.name:
        raise HTTPException(status_code=403, detail="task not owned by worker")

    # Resolve final state.
    finished = datetime.now(timezone.utc)
    if req.error == "timeout":
        new_state = TaskState.TIMEOUT
    elif tasks_repo.consume_cancel_signal(conn, req.task_id):
        new_state = TaskState.CANCELLED
    elif req.exit_code is not None and req.exit_code == 0 and req.error is None:
        new_state = TaskState.COMPLETED
    elif req.error is not None:
        new_state = TaskState.FAILED
    elif req.exit_code is not None and req.exit_code != 0:
        new_state = TaskState.FAILED
    else:
        new_state = TaskState.FAILED

    # Cancel from QUEUED already terminal; from RUNNING/CANCELLING valid.
    # If cancellation came in mid-flight, allow the worker's natural finish to
    # roll forward into CANCELLED (RUNNING -> CANCELLING -> CANCELLED, or
    # collapse RUNNING -> CANCELLING when not yet observed).
    if new_state == TaskState.CANCELLED and t.state == TaskState.RUNNING:
        tasks_repo.transition(conn, req.task_id, TaskState.CANCELLING)

    new = tasks_repo.transition(
        conn,
        req.task_id,
        new_state,
        finished_at=finished,
        exit_code=req.exit_code,
        final_pwd=req.final_pwd,
        error=req.error,
    )

    # update worker pwd if we received one
    if req.final_pwd:
        workers_repo.update_status(
            conn,
            name=w.name,
            status="IDLE",
            current_pwd=req.final_pwd,
            current_task_id=None,
        )
    else:
        workers_repo.update_status(
            conn, name=w.name, status="IDLE", current_task_id=None
        )

    # Record artifacts (worker has separately uploaded the blobs via /blob)
    for art in req.artifacts:
        # idempotent: skip duplicates
        existing = conn.execute(
            "SELECT id FROM artifacts WHERE task_id=? AND path=? AND sha256=?",
            (req.task_id, art.path, art.sha256),
        ).fetchone()
        if existing:
            continue
        tasks_repo.add_artifact(conn, req.task_id, art, blob_path="")
    return {"ok": True, "state": new.state.value}


@router.post("/blob")
async def upload_blob(
    task_id: str = Form(...),
    path: str = Form(...),
    sha256: str = Form(...),
    file: UploadFile = File(...),
    *,
    w: WorkerDep,
    conn: DBDep,
    settings: SettingsDep,
) -> dict:
    t = tasks_repo.get_task(conn, task_id)
    if t is None:
        raise HTTPException(status_code=404, detail="unknown task")
    if t.worker_name != w.name:
        raise HTTPException(status_code=403, detail="task not owned by worker")
    data = await file.read()
    actual = hashlib.sha256(data).hexdigest()
    if actual.lower() != sha256.lower():
        raise HTTPException(status_code=422, detail="sha256 mismatch")
    storage.store_artifact(settings.blobs_dir, task_id, path, data)
    art = Artifact(path=path, size=len(data), sha256=actual.lower())
    existing = conn.execute(
        "SELECT id FROM artifacts WHERE task_id=? AND path=? AND sha256=?",
        (task_id, art.path, art.sha256),
    ).fetchone()
    if not existing:
        tasks_repo.add_artifact(conn, task_id, art, blob_path=path)
    return {"ok": True, "size": art.size}
