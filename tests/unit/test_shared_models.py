"""Round-trip + invariants for shared pydantic models."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from remote_executor.shared import constants
from remote_executor.shared.models import (
    Artifact,
    AuthChallenge,
    AuthLoginRequest,
    AuthLoginResponse,
    LogChunk,
    LogStream,
    SignatureHeaders,
    Task,
    TaskKind,
    TaskLimits,
    TaskState,
    TaskSubmit,
    WorkerFinish,
    WorkerInitRequest,
    WorkerInitResponse,
    WorkerPollRequest,
    WorkerPollResponse,
    WorkerStatus,
)


def _fixed_dt() -> datetime:
    return datetime(2026, 4, 27, 10, 0, 0, tzinfo=UTC)


class TestTaskLimits:
    def test_defaults_match_design(self) -> None:
        limits = TaskLimits()
        assert limits.max_total_size_bytes == 100 * 1024 * 1024
        assert limits.max_files == 1000
        assert limits.timeout_sec is None

    def test_rejects_negative(self) -> None:
        with pytest.raises(ValueError):
            TaskLimits(max_total_size_bytes=-1)
        with pytest.raises(ValueError):
            TaskLimits(max_files=0)


class TestTaskRoundTrip:
    def test_minimal_task_round_trip(self) -> None:
        t = Task(
            task_id="tsk_01",
            worker_name="lab-server-exp1",
            submitter="alice",
            kind=TaskKind.command,
            payload="echo hi",
            collect=[],
            limits=TaskLimits(),
            state=TaskState.QUEUED,
            submitted_at=_fixed_dt(),
        )
        dumped = t.model_dump(mode="json")
        restored = Task.model_validate(dumped)
        assert restored == t
        # JSON-safe
        json.dumps(dumped)

    def test_state_machine_states_are_distinct(self) -> None:
        states = {
            TaskState.QUEUED,
            TaskState.RUNNING,
            TaskState.COMPLETED,
            TaskState.FAILED,
            TaskState.TIMEOUT,
            TaskState.CANCELLING,
            TaskState.CANCELLED,
        }
        assert len(states) == 7

    def test_submit_request_default_collect_empty(self) -> None:
        sub = TaskSubmit(worker_name="w1", kind=TaskKind.command, payload="echo hi")
        assert sub.collect == []
        assert sub.limits.max_files == 1000


class TestLogChunk:
    def test_validates_stream(self) -> None:
        c = LogChunk(task_id="tsk", seq=0, stream=LogStream.stdout, data_b64="aGk=")
        assert c.stream == LogStream.stdout

    def test_seq_non_negative(self) -> None:
        with pytest.raises(ValueError):
            LogChunk(task_id="t", seq=-1, stream=LogStream.stdout, data_b64="")


class TestArtifact:
    def test_round_trip(self) -> None:
        a = Artifact(path="outputs/a.log", size=42, sha256="ab" * 32)
        dumped = a.model_dump(mode="json")
        assert Artifact.model_validate(dumped) == a

    def test_sha256_must_be_hex_64(self) -> None:
        with pytest.raises(ValueError):
            Artifact(path="x", size=1, sha256="not-hex")


class TestSignatureHeaders:
    def test_round_trip_via_dict(self) -> None:
        h = SignatureHeaders(
            timestamp=1700000000,
            nonce="abc",
            key_fingerprint="SHA256:" + "A" * 43,
            signature="sigb64",
        )
        as_headers = h.to_headers()
        assert as_headers[constants.HDR_TIMESTAMP] == "1700000000"
        assert as_headers[constants.HDR_NONCE] == "abc"
        assert as_headers[constants.HDR_KEY_FP].startswith("SHA256:")
        assert as_headers[constants.HDR_SIG] == "sigb64"
        # parse round-trip
        parsed = SignatureHeaders.from_headers(as_headers)
        assert parsed == h


class TestWorkerProto:
    def test_init_round_trip(self) -> None:
        req = WorkerInitRequest(register_code="abc123", name="lab")
        assert req.name == "lab"
        resp = WorkerInitResponse(
            worker_token="t",
            worker_id=1,
            server_pubkey_b64="abc",
            server_key_fingerprint="SHA256:fp",
        )
        assert WorkerInitResponse.model_validate(resp.model_dump()) == resp

    def test_poll_round_trip(self) -> None:
        req = WorkerPollRequest(status=WorkerStatus.IDLE, current_task_id=None)
        assert req.status == WorkerStatus.IDLE
        resp = WorkerPollResponse(task=None, cancel_task_id=None)
        assert WorkerPollResponse.model_validate(resp.model_dump()) == resp

    def test_finish_round_trip(self) -> None:
        f = WorkerFinish(
            task_id="t",
            exit_code=0,
            final_pwd="/tmp",
            artifacts=[Artifact(path="a", size=1, sha256="aa" * 32)],
            error=None,
        )
        assert WorkerFinish.model_validate(f.model_dump()) == f


class TestAuthProto:
    def test_challenge_round_trip(self) -> None:
        c = AuthChallenge(challenge="xyz", expires_at=_fixed_dt())
        assert AuthChallenge.model_validate(c.model_dump(mode="json")) == c

    def test_login_round_trip(self) -> None:
        req = AuthLoginRequest(
            username="alice",
            password="pw",
            totp_code="123456",
            challenge="xyz",
            challenge_signature_b64="sig",
            key_fingerprint="SHA256:" + "B" * 43,
        )
        assert AuthLoginRequest.model_validate(req.model_dump()) == req
        resp = AuthLoginResponse(session_token="tok", expires_at=_fixed_dt())
        assert AuthLoginResponse.model_validate(resp.model_dump(mode="json")) == resp


class TestConstants:
    def test_canonical_header_names(self) -> None:
        assert constants.HDR_TIMESTAMP == "X-RE-Timestamp"
        assert constants.HDR_NONCE == "X-RE-Nonce"
        assert constants.HDR_KEY_FP == "X-RE-Key-Fingerprint"
        assert constants.HDR_SIG == "X-RE-Signature"

    def test_canonical_version_marker(self) -> None:
        assert constants.CANONICAL_VERSION == "RE-V1"
