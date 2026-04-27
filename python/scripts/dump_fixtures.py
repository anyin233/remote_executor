"""Produce wire-format fixture files for the Rust port.

The Rust workspace asserts byte-for-byte equivalence with this Python
implementation. We therefore freeze representative inputs here, run them
through the Python reference code, and write the canonical bytes /
fingerprints / signatures into JSON files under ``/fixtures/`` (relative
to the repo root by default). The Rust tests then load those files and
compare.

Usage:

    cd python
    uv run python scripts/dump_fixtures.py            # writes ../fixtures/
    uv run python scripts/dump_fixtures.py /tmp/out   # writes /tmp/out/

The script is idempotent and meant to be re-run whenever a fixture
bundle needs to be regenerated. It is the *last* thing removed in the
phase-12 cutover.
"""

from __future__ import annotations

import argparse
import base64
import datetime as _dt
import hashlib
import json
import sys
from pathlib import Path

# Make the in-tree package importable without a full `uv pip install`.
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent / "src"))

from remote_executor.shared import signing, task_signing  # noqa: E402
from remote_executor.shared.models import (  # noqa: E402
    Task,
    TaskKind,
    TaskLimits,
    TaskState,
)


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


# --------------------------------------------------------------------------
# canonical_request — the bytes signed by every ctl→server business request
# --------------------------------------------------------------------------

CANONICAL_REQUEST_CASES: list[dict] = [
    {
        "label": "empty_body_get",
        "method": "GET",
        "path": "/v1/workers",
        "ts": 1700000000,
        "nonce": "abc",
        "body": b"",
    },
    {
        "label": "json_post",
        "method": "POST",
        "path": "/v1/tasks",
        "ts": 1700000123,
        "nonce": "n0001",
        "body": b'{"hello":"world"}',
    },
    {
        "label": "method_lowercased_normalised_to_upper",
        "method": "post",
        "path": "/v1/tasks",
        "ts": 1700000200,
        "nonce": "n0002",
        "body": b"x",
    },
    {
        "label": "path_with_query_preserved",
        "method": "GET",
        "path": "/v1/tasks/x/log?since_seq=5&stream=stdout",
        "ts": 1700000300,
        "nonce": "n0003",
        "body": b"",
    },
    {
        "label": "unicode_path_segment",
        "method": "GET",
        "path": "/v1/files/数据/report.json",
        "ts": 1700000400,
        "nonce": "n0004",
        "body": b"",
    },
    {
        "label": "large_body_1kb",
        "method": "POST",
        "path": "/v1/upload",
        "ts": 1700000500,
        "nonce": "n0005",
        "body": (b"a" * 1024),
    },
    {
        "label": "binary_body_with_zeros",
        "method": "POST",
        "path": "/v1/blob",
        "ts": 1700000600,
        "nonce": "n0006",
        "body": bytes(range(256)),
    },
    {
        "label": "nonce_with_url_safe_chars",
        "method": "DELETE",
        "path": "/v1/sessions/abc",
        "ts": 1700000700,
        "nonce": "abc-_def123",
        "body": b"",
    },
    {
        "label": "long_path_no_query",
        "method": "GET",
        "path": "/v1/" + ("seg/" * 32) + "leaf",
        "ts": 1700000800,
        "nonce": "n0008",
        "body": b"",
    },
    {
        "label": "json_body_with_unicode",
        "method": "POST",
        "path": "/v1/messages",
        "ts": 1700000900,
        "nonce": "n0009",
        "body": '{"msg":"héllo, 世界"}'.encode(),
    },
    {
        "label": "head_method_zero_body",
        "method": "HEAD",
        "path": "/v1/healthz",
        "ts": 1700001000,
        "nonce": "n0010",
        "body": b"",
    },
    {
        "label": "patch_with_query_and_body",
        "method": "PATCH",
        "path": "/v1/tasks/tsk_abc?force=true",
        "ts": 1700001100,
        "nonce": "n0011",
        "body": b'{"state":"CANCELLED"}',
    },
]


def dump_canonical_request(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    cases_out = []
    for case in CANONICAL_REQUEST_CASES:
        canonical = signing.canonical_string(
            case["method"],
            case["path"],
            case["ts"],
            case["nonce"],
            case["body"],
        )
        cases_out.append(
            {
                "label": case["label"],
                "method": case["method"],
                "path": case["path"],
                "ts": case["ts"],
                "nonce": case["nonce"],
                "body_b64": _b64(case["body"]),
                "body_sha256_hex": (
                    hashlib.sha256(case["body"]).hexdigest()
                    if case["body"]
                    else "0" * 64
                ),
                "expected_canonical_b64": _b64(canonical),
            }
        )
    (out_dir / "cases.json").write_text(
        json.dumps({"cases": cases_out}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"  wrote {out_dir / 'cases.json'} ({len(cases_out)} cases)")


# --------------------------------------------------------------------------
# fingerprints — reference output for known SSH wire blobs
# --------------------------------------------------------------------------


CANONICAL_TASK_CASES: list[dict] = [
    {
        "label": "command_no_collect_default_limits",
        "kind": "command",
        "task_id": "tsk_aaaaaaaaaaaaaaaaaaaa",
        "worker_name": "lab-w1",
        "payload": "echo hello",
        "collect": [],
        "limits": {},
        "fetch_path": None,
        "worker_seq": 1,
    },
    {
        "label": "script_multi_glob_collect",
        "kind": "script",
        "task_id": "tsk_bbbbbbbbbbbbbbbbbbbb",
        "worker_name": "prod-1",
        "payload": "bash run.sh && python3 -m pytest",
        "collect": ["outputs/*.log", "results/**/*.json", "checkpoints/*.pt"],
        "limits": {"max_total_size_bytes": 1_073_741_824, "max_files": 5000, "timeout_sec": 7200},
        "fetch_path": None,
        "worker_seq": 42,
    },
    {
        "label": "fetch_with_path",
        "kind": "fetch",
        "task_id": "tsk_cccccccccccccccccccc",
        "worker_name": "lab-w1",
        "payload": "",
        "collect": ["*.ckpt"],
        "limits": {},
        "fetch_path": "/var/data/models",
        "worker_seq": 7,
    },
    {
        "label": "unicode_payload",
        "kind": "command",
        "task_id": "tsk_dddddddddddddddddddd",
        "worker_name": "数据-w1",
        "payload": "echo 'héllo, 世界 — RE-V1'",
        "collect": [],
        "limits": {},
        "fetch_path": None,
        "worker_seq": 100,
    },
    {
        "label": "large_worker_seq_above_2_32",
        "kind": "command",
        "task_id": "tsk_eeeeeeeeeeeeeeeeeeee",
        "worker_name": "lab-w1",
        "payload": "true",
        "collect": [],
        "limits": {},
        "fetch_path": None,
        "worker_seq": 5_000_000_000,
    },
    {
        "label": "timeout_sec_only",
        "kind": "script",
        "task_id": "tsk_ffffffffffffffffffff",
        "worker_name": "lab-w1",
        "payload": "sleep 30",
        "collect": [],
        "limits": {"timeout_sec": 30},
        "fetch_path": None,
        "worker_seq": 12,
    },
    {
        "label": "explicit_max_files_only",
        "kind": "command",
        "task_id": "tsk_gggggggggggggggggggg",
        "worker_name": "lab-w1",
        "payload": "ls",
        "collect": ["*"],
        "limits": {"max_files": 3},
        "fetch_path": None,
        "worker_seq": 13,
    },
    {
        "label": "explicit_max_total_size_only",
        "kind": "command",
        "task_id": "tsk_hhhhhhhhhhhhhhhhhhhh",
        "worker_name": "lab-w1",
        "payload": "ls",
        "collect": ["*"],
        "limits": {"max_total_size_bytes": 4096},
        "fetch_path": None,
        "worker_seq": 14,
    },
    {
        "label": "all_limits_non_default",
        "kind": "script",
        "task_id": "tsk_iiiiiiiiiiiiiiiiiiii",
        "worker_name": "lab-w1",
        "payload": "true",
        "collect": ["a", "b"],
        "limits": {"max_total_size_bytes": 999, "max_files": 99, "timeout_sec": 9},
        "fetch_path": None,
        "worker_seq": 15,
    },
    {
        "label": "payload_with_control_chars",
        "kind": "script",
        "task_id": "tsk_jjjjjjjjjjjjjjjjjjjj",
        "worker_name": "lab-w1",
        "payload": "echo line1\nset -e\nexit 0\n",
        "collect": [],
        "limits": {},
        "fetch_path": None,
        "worker_seq": 16,
    },
]


def dump_canonical_task(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    cases_out = []
    for case in CANONICAL_TASK_CASES:
        # Construct the Task with whichever limits the case specifies (Python
        # falls back to defaults for omitted fields). State / timestamps /
        # outputs are mutable fields and are intentionally NOT supplied — they
        # must not influence canonical bytes anyway.
        limits_kwargs = case["limits"] or {}
        limits = TaskLimits(**limits_kwargs)
        task = Task(
            task_id=case["task_id"],
            worker_name=case["worker_name"],
            submitter="alice",
            kind=TaskKind(case["kind"]),
            payload=case["payload"],
            collect=list(case["collect"]),
            limits=limits,
            state=TaskState.QUEUED,
            submitted_at=_dt.datetime(2026, 4, 27, tzinfo=_dt.timezone.utc),
            fetch_path=case["fetch_path"],
            worker_seq=case["worker_seq"],
        )
        canonical = task_signing.canonical_task_bytes(task)
        # Also dump the model_dump_json so the Rust serde Task can be parsed
        # from the same bytes Python emits.
        task_json = json.loads(task.model_dump_json())
        cases_out.append(
            {
                "label": case["label"],
                "task_json": task_json,
                "expected_canonical_b64": _b64(canonical),
            }
        )
    (out_dir / "cases.json").write_text(
        json.dumps({"cases": cases_out}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"  wrote {out_dir / 'cases.json'} ({len(cases_out)} cases)")


def dump_signatures(out_dir: Path) -> None:
    """Dump deterministic ed25519 sign/verify cases.

    The Python `cryptography.Ed25519PrivateKey.sign()` is deterministic for a
    given key+message (RFC 8032), so we can ship known signatures the Rust
    side must accept and re-produce."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as _ser

    out_dir.mkdir(parents=True, exist_ok=True)

    seeds = [
        ("ed25519_seed_a", bytes([1] * 32)),
        ("ed25519_seed_b", bytes([2] * 32)),
        ("ed25519_seed_c", bytes(range(32))),
    ]
    messages = [
        b"",
        b"canonical-bytes",
        "héllo, 世界".encode("utf-8"),
        bytes(range(256)),
    ]
    cases = []
    for label, seed in seeds:
        priv = Ed25519PrivateKey.from_private_bytes(seed)
        # SSH wire pubkey blob for this priv key
        raw_pub = priv.public_key().public_bytes(
            encoding=_ser.Encoding.Raw,
            format=_ser.PublicFormat.Raw,
        )
        pub_blob = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw_pub)
        for i, msg in enumerate(messages):
            raw_sig = priv.sign(msg)
            wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw_sig)
            cases.append(
                {
                    "label": f"{label}_msg{i}",
                    "pubkey_blob_b64": _b64(pub_blob),
                    "fingerprint": signing.fingerprint_pubkey_blob(pub_blob),
                    "message_b64": _b64(msg),
                    "signature_wire_b64": _b64(wire),
                }
            )
    (out_dir / "cases.json").write_text(
        json.dumps({"cases": cases}, indent=2) + "\n", encoding="utf-8"
    )
    print(f"  wrote {out_dir / 'cases.json'} ({len(cases)} cases)")


def dump_fingerprints(out_dir: Path) -> None:
    """A handful of known pubkey blobs and the fingerprints they MUST produce."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # Construct deterministic Ed25519 blobs by feeding fixed 32-byte raw keys
    # into the SSH wire format ssh_string("ssh-ed25519") || ssh_string(raw32).
    cases = []
    for label, raw_key in [
        ("ed25519_zeros", bytes(32)),
        ("ed25519_seq", bytes(range(32))),
        ("ed25519_high", bytes([0xFF] * 32)),
    ]:
        blob = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw_key)
        cases.append(
            {
                "label": label,
                "blob_b64": _b64(blob),
                "expected_fingerprint": signing.fingerprint_pubkey_blob(blob),
            }
        )
    (out_dir / "cases.json").write_text(
        json.dumps({"cases": cases}, indent=2) + "\n", encoding="utf-8"
    )
    print(f"  wrote {out_dir / 'cases.json'} ({len(cases)} cases)")


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument(
        "out_dir",
        nargs="?",
        default=str(_HERE.parent.parent / "fixtures"),
        help="output directory (default: ../fixtures relative to /python)",
    )
    args = p.parse_args()

    out = Path(args.out_dir).resolve()
    print(f"writing fixtures to {out}")
    dump_canonical_request(out / "canonical_request")
    dump_canonical_task(out / "canonical_task")
    dump_fingerprints(out / "fingerprints")
    dump_signatures(out / "signatures")
    print("done")


if __name__ == "__main__":
    main()
