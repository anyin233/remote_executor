"""Blob storage on the local filesystem.

Layout
------
``<data_dir>/blobs/<task_id>/stdout.log``
``<data_dir>/blobs/<task_id>/stderr.log``
``<data_dir>/blobs/<task_id>/artifacts/<sanitized-path>``

Log streams are append-only files; ``seq`` is the byte offset of the next
unwritten byte. The server persists the cumulative size in the tasks table
to avoid re-stat'ing on hot paths.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from ..shared.models import LogStream


def task_dir(blobs_root: Path, task_id: str) -> Path:
    return blobs_root / task_id


def log_path(blobs_root: Path, task_id: str, stream: LogStream | str) -> Path:
    s = stream.value if isinstance(stream, LogStream) else stream
    return task_dir(blobs_root, task_id) / f"{s}.log"


def artifacts_dir(blobs_root: Path, task_id: str) -> Path:
    return task_dir(blobs_root, task_id) / "artifacts"


def ensure_task_dir(blobs_root: Path, task_id: str) -> Path:
    d = task_dir(blobs_root, task_id)
    d.mkdir(parents=True, exist_ok=True)
    artifacts_dir(blobs_root, task_id).mkdir(parents=True, exist_ok=True)
    return d


def append_log(blobs_root: Path, task_id: str, stream: LogStream, data: bytes) -> int:
    """Append ``data`` to the appropriate log file. Returns the new size."""
    ensure_task_dir(blobs_root, task_id)
    p = log_path(blobs_root, task_id, stream)
    with open(p, "ab") as f:
        f.write(data)
    return p.stat().st_size


def read_log_slice(
    blobs_root: Path, task_id: str, stream: LogStream, since: int
) -> tuple[bytes, int]:
    """Read bytes >= ``since``. Returns (data, new_seq)."""
    p = log_path(blobs_root, task_id, stream)
    if not p.exists():
        return b"", since
    size = p.stat().st_size
    if size <= since:
        return b"", since
    with open(p, "rb") as f:
        f.seek(since)
        data = f.read()
    return data, size


def store_artifact(
    blobs_root: Path, task_id: str, rel_path: str, data: bytes
) -> Path:
    """Store an artifact byte blob. ``rel_path`` is the original path declared
    by the worker — we sanitize to keep within the artifacts subtree."""
    base = artifacts_dir(blobs_root, task_id)
    safe = _sanitize_relpath(rel_path)
    dst = base / safe
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(dst, "wb") as f:
        f.write(data)
    return dst


def _sanitize_relpath(p: str) -> str:
    """Accept only relative, non-traversing paths. ``..`` segments and absolute
    paths are an error so they surface in tests/audit instead of being silently
    rewritten."""
    if p.startswith("/") or p.startswith("\\"):
        raise ValueError(f"refusing absolute path: {p!r}")
    parts: list[str] = []
    for seg in p.replace("\\", "/").split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            raise ValueError(f"refusing parent-traversal segment in: {p!r}")
        parts.append(seg)
    if not parts:
        raise ValueError(f"refusing empty/blank path: {p!r}")
    return "/".join(parts)


def delete_task_blobs(blobs_root: Path, task_id: str) -> int:
    """Recursively remove a task directory; returns bytes freed (best-effort)."""
    d = task_dir(blobs_root, task_id)
    if not d.exists():
        return 0
    freed = 0
    for root, _dirs, files in os.walk(d):
        for f in files:
            try:
                freed += (Path(root) / f).stat().st_size
            except OSError:  # pragma: no cover
                pass
    shutil.rmtree(d, ignore_errors=True)
    return freed
