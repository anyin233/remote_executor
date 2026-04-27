"""Trust-on-first-use cert pinning."""

from __future__ import annotations

from pathlib import Path

import pytest

from remote_executor.shared import tofu


def test_compute_fingerprint_from_der() -> None:
    der = b"\x30\x82" + b"\x00" * 8
    fp = tofu.fingerprint_der(der)
    assert fp.startswith("sha256:")
    assert len(fp) == len("sha256:") + 64


def test_pin_and_check_round_trip(tmp_path: Path) -> None:
    p = tmp_path / "known"
    fp = tofu.fingerprint_der(b"abc")
    tofu.pin(p, "re.example.com:8443", fp)
    assert tofu.check(p, "re.example.com:8443", fp) is True


def test_check_rejects_mismatch(tmp_path: Path) -> None:
    p = tmp_path / "known"
    tofu.pin(p, "h", "sha256:" + "a" * 64)
    with pytest.raises(tofu.HostKeyMismatch):
        tofu.check(p, "h", "sha256:" + "b" * 64)


def test_check_first_seen_writes_pin(tmp_path: Path) -> None:
    p = tmp_path / "known"
    fp = "sha256:" + "c" * 64
    # tofu_check_or_pin pins on first sight if file doesn't have host
    assert tofu.check_or_pin(p, "h", fp) is True
    # second call with same fp returns True
    assert tofu.check_or_pin(p, "h", fp) is True
    # different fp raises
    with pytest.raises(tofu.HostKeyMismatch):
        tofu.check_or_pin(p, "h", "sha256:" + "d" * 64)


def test_load_handles_missing_file(tmp_path: Path) -> None:
    p = tmp_path / "missing"
    assert tofu.load(p) == {}
