"""Controller-facing worker management: list workers, fetch task on a worker."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from ...shared.models import Task, TaskKind, TaskLimits
from .. import audit, tasks_repo, workers_repo
from ..app import DBDep, SignedUserDep

router = APIRouter(prefix="/v1", tags=["workers"])


@router.get("/workers")
def list_workers(sess: SignedUserDep, conn: DBDep) -> list[dict]:  # noqa: ARG001
    out: list[dict] = []
    for w in workers_repo.list_all(conn):
        out.append(
            {
                "name": w.name,
                "status": w.status,
                "current_pwd": w.current_pwd,
                "current_task_id": w.current_task_id,
                "last_poll_at": w.last_poll_at,
            }
        )
    return out


@router.post("/workers/{name}/fetch", response_model=Task)
def fetch_files(
    name: str,
    body: dict,
    sess: SignedUserDep,
    conn: DBDep,
    request: Request,
) -> Task:
    w = workers_repo.lookup_by_name(conn, name)
    if w is None:
        raise HTTPException(status_code=404, detail="unknown worker")

    path = body.get("path")
    glob = body.get("glob")
    if not path or not glob:
        raise HTTPException(status_code=422, detail="missing path/glob")

    tid = tasks_repo.new_task_id()
    t = tasks_repo.insert_task(
        conn,
        task_id=tid,
        worker_name=name,
        submitter=getattr(request.state, "username", None) or f"user:{sess.user_id}",
        kind=TaskKind.fetch,
        payload="",
        collect=[glob],
        limits=TaskLimits(),
        fetch_path=path,
    )
    audit.log(
        conn,
        actor=getattr(request.state, "username", None),
        action="fetch",
        target=tid,
        key_fingerprint=sess.fingerprint,
        metadata={"worker": name, "path": path, "glob": glob},
    )
    return t
