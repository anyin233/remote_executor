"""Glob-based file collection for worker artifact upload.

The worker calls ``collect`` after a task finishes. Limits in
``TaskLimits`` are enforced strictly per design §6.1: any breach raises
``QuotaExceeded`` and the caller marks the task FAILED with that reason.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from ..shared.models import TaskLimits


class QuotaExceeded(Exception):
    """Raised when the collected set blows past max files or total bytes."""


@dataclass
class Collected:
    rel_path: str
    abs_path: Path
    size: int
    sha256: str


def collect(*, root: Path, patterns: list[str], limits: TaskLimits) -> list[Collected]:
    if not patterns:
        return []
    seen: set[str] = set()
    out: list[Collected] = []
    total = 0

    for pat in patterns:
        for abs_path in sorted(root.glob(pat)):
            if not abs_path.is_file():
                continue
            try:
                rel = abs_path.resolve().relative_to(root.resolve())
            except ValueError:
                # symlink that escapes the root; skip
                continue
            rel_str = rel.as_posix()
            if rel_str in seen:
                continue
            seen.add(rel_str)
            data = abs_path.read_bytes()
            size = len(data)
            sha = hashlib.sha256(data).hexdigest()
            total += size
            if len(seen) > limits.max_files:
                raise QuotaExceeded(
                    f"max_files exceeded ({len(seen)} > {limits.max_files})"
                )
            if total > limits.max_total_size_bytes:
                raise QuotaExceeded(
                    f"max_total_size_bytes exceeded ({total} > {limits.max_total_size_bytes})"
                )
            out.append(Collected(rel_path=rel_str, abs_path=abs_path, size=size, sha256=sha))

    return out
