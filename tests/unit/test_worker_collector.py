"""Tests for the worker file collector."""

from __future__ import annotations

from pathlib import Path

import pytest

from remote_executor.shared.models import TaskLimits
from remote_executor.worker import collector


def test_collect_glob_recursive(tmp_path: Path) -> None:
    (tmp_path / "outputs").mkdir()
    (tmp_path / "outputs" / "a.log").write_text("aaa")
    (tmp_path / "outputs" / "sub").mkdir()
    (tmp_path / "outputs" / "sub" / "b.log").write_text("bb")
    (tmp_path / "outputs" / "ignore.txt").write_text("noo")

    out = collector.collect(
        root=tmp_path,
        patterns=["outputs/**/*.log"],
        limits=TaskLimits(),
    )
    paths = sorted(item.rel_path for item in out)
    assert paths == ["outputs/a.log", "outputs/sub/b.log"]
    # sha256 + size populated
    for item in out:
        assert len(item.sha256) == 64
        assert item.size == len(Path(tmp_path / item.rel_path).read_bytes())


def test_collect_no_patterns_yields_empty(tmp_path: Path) -> None:
    (tmp_path / "outputs.log").write_text("x")
    out = collector.collect(root=tmp_path, patterns=[], limits=TaskLimits())
    assert out == []


def test_collect_size_limit_raises(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("a" * 200)
    (tmp_path / "b.log").write_text("b" * 200)
    with pytest.raises(collector.QuotaExceeded):
        collector.collect(
            root=tmp_path,
            patterns=["*.log"],
            limits=TaskLimits(max_total_size_bytes=300, max_files=10),
        )


def test_collect_file_count_limit_raises(tmp_path: Path) -> None:
    for i in range(5):
        (tmp_path / f"a{i}.log").write_text("x")
    with pytest.raises(collector.QuotaExceeded):
        collector.collect(
            root=tmp_path,
            patterns=["*.log"],
            limits=TaskLimits(max_total_size_bytes=10_000, max_files=2),
        )


def test_dedups_same_path(tmp_path: Path) -> None:
    (tmp_path / "x.log").write_text("a")
    out = collector.collect(
        root=tmp_path,
        patterns=["*.log", "x.log"],
        limits=TaskLimits(),
    )
    assert [i.rel_path for i in out] == ["x.log"]


def test_skips_directories(tmp_path: Path) -> None:
    (tmp_path / "outputs").mkdir()
    (tmp_path / "outputs" / "a.log").write_text("a")
    out = collector.collect(
        root=tmp_path,
        patterns=["outputs", "outputs/*"],
        limits=TaskLimits(),
    )
    assert [i.rel_path for i in out] == ["outputs/a.log"]
