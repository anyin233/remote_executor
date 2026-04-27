"""Canonical task-bytes + sign/verify helpers (server -> worker direction)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_executor.shared import task_signing
from remote_executor.shared.models import Task, TaskKind, TaskLimits, TaskState


def _task(**overrides) -> Task:
    base = dict(
        task_id="tsk_xyz",
        worker_name="lab-w1",
        submitter="alice",
        kind=TaskKind.command,
        payload="echo hi",
        collect=["outputs/*.log"],
        limits=TaskLimits(max_total_size_bytes=1024, max_files=10, timeout_sec=None),
        state=TaskState.QUEUED,
        submitted_at=datetime(2026, 4, 27, tzinfo=UTC),
    )
    base.update(overrides)
    return Task(**base)


class TestCanonicalTaskBytes:
    def test_stable(self) -> None:
        a = task_signing.canonical_task_bytes(_task())
        b = task_signing.canonical_task_bytes(_task())
        assert a == b
        assert a.startswith(b"TASK-V1\n")

    def test_changes_with_payload(self) -> None:
        a = task_signing.canonical_task_bytes(_task(payload="echo a"))
        b = task_signing.canonical_task_bytes(_task(payload="echo b"))
        assert a != b

    def test_changes_with_worker_name(self) -> None:
        a = task_signing.canonical_task_bytes(_task(worker_name="w1"))
        b = task_signing.canonical_task_bytes(_task(worker_name="w2"))
        assert a != b

    def test_changes_with_collect(self) -> None:
        a = task_signing.canonical_task_bytes(_task(collect=["a"]))
        b = task_signing.canonical_task_bytes(_task(collect=["b"]))
        assert a != b

    def test_changes_with_limits(self) -> None:
        a = task_signing.canonical_task_bytes(
            _task(limits=TaskLimits(max_total_size_bytes=1024, max_files=10))
        )
        b = task_signing.canonical_task_bytes(
            _task(limits=TaskLimits(max_total_size_bytes=2048, max_files=10))
        )
        assert a != b

    def test_changes_with_kind_and_fetch_path(self) -> None:
        t1 = _task(kind=TaskKind.fetch, payload="", fetch_path="/data")
        t2 = _task(kind=TaskKind.fetch, payload="", fetch_path="/other")
        assert task_signing.canonical_task_bytes(t1) != task_signing.canonical_task_bytes(t2)

    def test_independent_of_state_and_timestamps(self) -> None:
        # state, started_at, finished_at, exit_code, etc. are server-mutated and
        # should NOT influence the signed canonical bytes.
        a = task_signing.canonical_task_bytes(_task(state=TaskState.QUEUED))
        b = task_signing.canonical_task_bytes(_task(state=TaskState.RUNNING))
        assert a == b


class TestSignVerify:
    def test_round_trip(self) -> None:
        priv = Ed25519PrivateKey.generate()
        t = _task()
        sig_b64, fp = task_signing.sign_task(priv, t)
        assert isinstance(sig_b64, str)
        assert fp.startswith("SHA256:")
        # verify with the same public key blob
        pub_blob = task_signing.public_blob(priv)
        task_signing.verify_task(t, signature_b64=sig_b64, server_pubkey_blob=pub_blob)

    def test_reject_tampered_payload(self) -> None:
        priv = Ed25519PrivateKey.generate()
        t = _task()
        sig_b64, _ = task_signing.sign_task(priv, t)
        tampered = _task(payload="echo evil")
        with pytest.raises(task_signing.TaskSignatureError):
            task_signing.verify_task(
                tampered, signature_b64=sig_b64, server_pubkey_blob=task_signing.public_blob(priv)
            )

    def test_reject_wrong_pubkey(self) -> None:
        priv1 = Ed25519PrivateKey.generate()
        priv2 = Ed25519PrivateKey.generate()
        t = _task()
        sig_b64, _ = task_signing.sign_task(priv1, t)
        with pytest.raises(task_signing.TaskSignatureError):
            task_signing.verify_task(
                t, signature_b64=sig_b64, server_pubkey_blob=task_signing.public_blob(priv2)
            )

    def test_reject_garbage_signature(self) -> None:
        priv = Ed25519PrivateKey.generate()
        t = _task()
        with pytest.raises(task_signing.TaskSignatureError):
            task_signing.verify_task(
                t, signature_b64="not-base64!!!", server_pubkey_blob=task_signing.public_blob(priv)
            )
