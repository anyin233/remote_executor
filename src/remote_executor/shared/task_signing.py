"""Server → worker task signing.

The server holds an ed25519 ``task_signing_key``. Every task it hands to a
worker (via the ``poll`` response) is wrapped in :class:`SignedTask`:

- ``signature_b64`` — SSH-wire signature over :func:`canonical_task_bytes`
- ``server_key_fingerprint`` — which server pubkey signed it

The worker keeps the server's public key (delivered during ``init``) and
verifies the signature *before* executing the payload.

Only fields that affect *what the worker actually does* enter the canonical
bytes — ``state``, ``started_at`` etc. mutate over time on the server and
must not invalidate signatures.
"""

from __future__ import annotations

import base64
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import signing
from .models import Task

CANONICAL_TASK_VERSION = "TASK-V1"


class TaskSignatureError(Exception):
    """Raised when a task signature is missing, malformed, or invalid."""


def canonical_task_bytes(task: Task) -> bytes:
    """Stable, deterministic byte-string for the parts of ``task`` the worker
    must trust. Independent of state machine fields and timestamps."""
    payload = {
        "task_id": task.task_id,
        "worker_name": task.worker_name,
        "worker_seq": int(task.worker_seq),
        "kind": task.kind.value,
        "payload": task.payload,
        "collect": list(task.collect),
        "limits": task.limits.model_dump(mode="json"),
        "fetch_path": task.fetch_path,
    }
    return CANONICAL_TASK_VERSION.encode() + b"\n" + json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def public_blob(priv: Ed25519PrivateKey) -> bytes:
    """Return the SSH-wire public-key blob for an ed25519 key."""
    pub = priv.public_key()
    text = pub.public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    ).decode()
    return base64.b64decode(text.split()[1])


def sign_task(priv: Ed25519PrivateKey, task: Task) -> tuple[str, str]:
    """Sign ``task`` with the server's private key.

    Returns ``(signature_b64, server_key_fingerprint)``. The signature is in
    SSH wire format ``string("ssh-ed25519") || string(raw_sig)``, base64
    encoded — matching the encoding used for ctl→server signatures.
    """
    canonical = canonical_task_bytes(task)
    raw = priv.sign(canonical)
    wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
    sig_b64 = base64.b64encode(wire).decode()
    fp = signing.fingerprint_pubkey_blob(public_blob(priv))
    return sig_b64, fp


def verify_task(
    task: Task,
    *,
    signature_b64: str,
    server_pubkey_blob: bytes,
) -> None:
    """Verify ``signature_b64`` against ``task``'s canonical bytes.

    Raises :class:`TaskSignatureError` on any failure (decode error, alg
    mismatch, signature mismatch, unsupported key).
    """
    try:
        wire = base64.b64decode(signature_b64, validate=False)
    except Exception as e:
        raise TaskSignatureError("signature is not valid base64") from e

    canonical = canonical_task_bytes(task)
    try:
        signing.verify_ssh_wire_signature(
            pubkey_blob=server_pubkey_blob,
            signature_wire=wire,
            message=canonical,
        )
    except (signing.SignatureVerifyError, signing.UnsupportedKeyAlgorithm, ValueError) as e:
        raise TaskSignatureError(str(e)) from e


def _ensure_ed25519(key: object) -> Ed25519PrivateKey:
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("server task-signing key must be ed25519")
    return key


def load_private_pem(pem: bytes) -> Ed25519PrivateKey:
    return _ensure_ed25519(serialization.load_pem_private_key(pem, password=None))


def dump_private_pem(priv: Ed25519PrivateKey) -> bytes:
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_blob_from_pem(pem: bytes) -> bytes:
    return public_blob(load_private_pem(pem))


def public_key_from_blob(blob: bytes) -> Ed25519PublicKey:
    parsed = signing.parse_pubkey_blob(blob)
    if parsed.alg != "ssh-ed25519":
        raise TaskSignatureError(f"server task-signing pubkey must be ed25519, got {parsed.alg}")
    return parsed.key  # type: ignore[return-value]
