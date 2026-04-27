"""Tests for the on-disk blob storage."""

from __future__ import annotations

from pathlib import Path

import pytest

from remote_executor.server import storage
from remote_executor.shared.models import LogStream


class TestLogs:
    def test_append_and_read(self, tmp_path: Path) -> None:
        size = storage.append_log(tmp_path, "t1", LogStream.stdout, b"hello")
        assert size == 5
        size2 = storage.append_log(tmp_path, "t1", LogStream.stdout, b" world")
        assert size2 == 11
        data, seq = storage.read_log_slice(tmp_path, "t1", LogStream.stdout, 0)
        assert data == b"hello world"
        assert seq == 11

    def test_read_since_offset(self, tmp_path: Path) -> None:
        storage.append_log(tmp_path, "t1", LogStream.stdout, b"abcdefg")
        data, seq = storage.read_log_slice(tmp_path, "t1", LogStream.stdout, 3)
        assert data == b"defg"
        assert seq == 7

    def test_read_missing(self, tmp_path: Path) -> None:
        data, seq = storage.read_log_slice(tmp_path, "missing", LogStream.stdout, 0)
        assert data == b""
        assert seq == 0

    def test_read_no_new(self, tmp_path: Path) -> None:
        storage.append_log(tmp_path, "t1", LogStream.stdout, b"abc")
        data, seq = storage.read_log_slice(tmp_path, "t1", LogStream.stdout, 3)
        assert data == b""
        assert seq == 3


class TestArtifacts:
    def test_store_and_path(self, tmp_path: Path) -> None:
        p = storage.store_artifact(tmp_path, "t", "outputs/a.log", b"hi")
        assert p.read_bytes() == b"hi"
        assert p.is_relative_to(storage.artifacts_dir(tmp_path, "t"))

    def test_rejects_traversal(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            storage.store_artifact(tmp_path, "t", "../../etc/passwd", b"x")
        with pytest.raises(ValueError):
            storage.store_artifact(tmp_path, "t", "/etc/passwd", b"x")
        with pytest.raises(ValueError):
            storage.store_artifact(tmp_path, "t", "", b"x")


class TestDelete:
    def test_delete_blobs(self, tmp_path: Path) -> None:
        storage.append_log(tmp_path, "t", LogStream.stdout, b"abc")
        storage.store_artifact(tmp_path, "t", "x.log", b"abc")
        freed = storage.delete_task_blobs(tmp_path, "t")
        assert freed >= 6
        assert not storage.task_dir(tmp_path, "t").exists()
