"""Canonical request string + SSH wire helpers + key fingerprint / verification.

Both ctl (signer) and server (verifier) compute the **same** canonical bytes
from a request, so this module lives in ``shared``. Verification is here too
so the worker doesn't pull in heavy framework code.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers

from . import constants


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------


class SignatureVerifyError(Exception):
    """Raised when an SSH-wire signature does not verify."""


class UnsupportedKeyAlgorithm(Exception):
    """Raised when a key uses an unsupported algorithm or insufficient strength."""


# --------------------------------------------------------------------------
# Canonical string
# --------------------------------------------------------------------------


def canonical_string(method: str, path: str, timestamp: int, nonce: str, body: bytes) -> bytes:
    """Build the canonical request string (design §7.2).

    ``RE-V1\\n<METHOD>\\n<PATH+QUERY>\\n<TS>\\n<NONCE>\\n<BODY-SHA256-HEX>\\n``

    Empty bodies use 64 zeros instead of the sha256 of the empty string, by
    explicit design — this shortcut does not change security since both ends
    agree on the convention.
    """

    body_hash = "0" * 64 if not body else hashlib.sha256(body).hexdigest()
    text = (
        f"{constants.CANONICAL_VERSION}\n"
        f"{method.upper()}\n"
        f"{path}\n"
        f"{timestamp}\n"
        f"{nonce}\n"
        f"{body_hash}\n"
    )
    return text.encode("utf-8")


# --------------------------------------------------------------------------
# SSH wire format primitives (RFC 4251 §5)
# --------------------------------------------------------------------------


def ssh_string(b: bytes) -> bytes:
    """Encode a length-prefixed SSH string."""
    return struct.pack(">I", len(b)) + b


def read_ssh_string(buf: bytes) -> tuple[bytes, bytes]:
    """Decode one SSH string from the front of ``buf``; return (value, rest)."""
    if len(buf) < 4:
        raise ValueError("ssh string: short header")
    (n,) = struct.unpack(">I", buf[:4])
    if len(buf) < 4 + n:
        raise ValueError("ssh string: truncated")
    return buf[4 : 4 + n], buf[4 + n :]


def _read_ssh_mpint(buf: bytes) -> tuple[int, bytes]:
    raw, rest = read_ssh_string(buf)
    if not raw:
        return 0, rest
    return int.from_bytes(raw, "big", signed=True), rest


# --------------------------------------------------------------------------
# Public-key blob parsing & fingerprint
# --------------------------------------------------------------------------


@dataclass
class ParsedPubKey:
    alg: str  # "ssh-ed25519" or "ssh-rsa"
    key: object  # Ed25519PublicKey | RSAPublicKey
    blob: bytes

    def verify_raw(self, signature: bytes, message: bytes, *, sig_alg: str | None = None) -> None:
        """Verify a *raw* signature (not SSH-wire-wrapped) against a message.

        ``sig_alg`` is required for RSA (must be ``rsa-sha2-512``); for ed25519
        the algorithm is implicit.
        """
        if self.alg == "ssh-ed25519":
            assert isinstance(self.key, Ed25519PublicKey)
            try:
                self.key.verify(signature, message)
            except InvalidSignature as e:
                raise SignatureVerifyError("ed25519 signature did not verify") from e
        elif self.alg == "ssh-rsa":
            if sig_alg != "rsa-sha2-512":
                raise UnsupportedKeyAlgorithm(
                    f"RSA must use rsa-sha2-512 (got {sig_alg!r})"
                )
            assert isinstance(self.key, RSAPublicKey)
            if self.key.key_size < constants.RSA_MIN_BITS:
                raise UnsupportedKeyAlgorithm(
                    f"RSA key too small: {self.key.key_size} < {constants.RSA_MIN_BITS}"
                )
            try:
                self.key.verify(signature, message, padding.PKCS1v15(), hashes.SHA512())
            except InvalidSignature as e:
                raise SignatureVerifyError("rsa-sha2-512 signature did not verify") from e
        else:  # pragma: no cover -- guarded at parse time
            raise UnsupportedKeyAlgorithm(self.alg)


def parse_pubkey_blob(blob: bytes) -> ParsedPubKey:
    """Parse a raw SSH public-key blob (the bytes that ``base64`` of a public
    key file decodes to). Reject unsupported algorithms and weak RSA keys."""

    alg_bytes, rest = read_ssh_string(blob)
    alg = alg_bytes.decode("ascii", errors="replace")

    if alg == "ssh-ed25519":
        raw, _ = read_ssh_string(rest)
        if len(raw) != 32:
            raise UnsupportedKeyAlgorithm("ed25519 raw key must be 32 bytes")
        key = Ed25519PublicKey.from_public_bytes(raw)
        return ParsedPubKey(alg=alg, key=key, blob=blob)

    if alg == "ssh-rsa":
        e, rest2 = _read_ssh_mpint(rest)
        n, _ = _read_ssh_mpint(rest2)
        pub = RSAPublicNumbers(e=e, n=n).public_key()
        if pub.key_size < constants.RSA_MIN_BITS:
            raise UnsupportedKeyAlgorithm(
                f"RSA key too small: {pub.key_size} < {constants.RSA_MIN_BITS}"
            )
        return ParsedPubKey(alg=alg, key=pub, blob=blob)

    raise UnsupportedKeyAlgorithm(alg)


def fingerprint_pubkey_blob(blob: bytes) -> str:
    """OpenSSH-compatible ``SHA256:<base64-no-pad>`` fingerprint."""
    digest = hashlib.sha256(blob).digest()
    b64 = base64.b64encode(digest).rstrip(b"=").decode("ascii")
    return f"SHA256:{b64}"


# --------------------------------------------------------------------------
# Signature verification (SSH-wire format)
# --------------------------------------------------------------------------


def verify_ssh_wire_signature(
    *, pubkey_blob: bytes, signature_wire: bytes, message: bytes
) -> None:
    """Verify a signature returned by ``ssh-agent`` (SSH wire format).

    The wire format is ``string(alg) || string(raw_sig)``. We:

    1. Parse the algorithm from the signature and the public-key blob.
    2. Cross-check that they're compatible (ed25519↔ssh-ed25519,
       rsa-sha2-512↔ssh-rsa).
    3. Verify against ``message`` (the canonical request bytes).
    """

    alg_bytes, rest = read_ssh_string(signature_wire)
    sig_alg = alg_bytes.decode("ascii", errors="replace")
    raw_sig, _ = read_ssh_string(rest)

    pub = parse_pubkey_blob(pubkey_blob)

    if pub.alg == "ssh-ed25519" and sig_alg != "ssh-ed25519":
        raise SignatureVerifyError(f"signature alg {sig_alg!r} does not match key alg {pub.alg!r}")
    if pub.alg == "ssh-rsa" and sig_alg != "rsa-sha2-512":
        raise SignatureVerifyError(
            f"signature alg {sig_alg!r} not allowed for ssh-rsa key (must be rsa-sha2-512)"
        )

    pub.verify_raw(raw_sig, message, sig_alg=sig_alg)


# --------------------------------------------------------------------------
# Convenience: extract the bare blob from an OpenSSH-format public key file
# --------------------------------------------------------------------------


def parse_openssh_pubkey_text(text: str) -> tuple[bytes, str]:
    """Given ``ssh-ed25519 <base64> [comment]``, return (blob, comment)."""
    parts = text.strip().split(None, 2)
    if len(parts) < 2:
        raise ValueError("not an OpenSSH public-key line")
    alg, b64, *rest = parts
    blob = base64.b64decode(b64)
    parsed = parse_pubkey_blob(blob)
    if parsed.alg != alg:
        raise ValueError(f"alg field {alg!r} does not match key blob alg {parsed.alg!r}")
    comment = rest[0] if rest else ""
    return blob, comment
