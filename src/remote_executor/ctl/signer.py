"""ctl-side request signers.

A signer holds a key (or talks to ``ssh-agent``) and produces SSH-wire-format
signatures over arbitrary bytes. The two production implementations:

- ``KeyFileSigner``: loads an OpenSSH-format private key (passphraseless or
  via password callback) — useful for headless CI.
- ``AgentSigner``: talks the SSH agent protocol (``SSH_AUTH_SOCK``) — the
  recommended path for humans, since the private key never leaves the agent
  (1Password, ssh-agent, gpg-agent, Yubikey-PKCS11, …).
"""

from __future__ import annotations

import base64
import os
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from ..shared import constants, signing


class Signer(Protocol):
    @property
    def fingerprint(self) -> str: ...
    @property
    def pubkey_blob(self) -> bytes: ...
    def sign(self, data: bytes) -> bytes: ...  # SSH wire format (alg||sig)


# --------------------------------------------------------------------------
# Private-key file signer
# --------------------------------------------------------------------------


@dataclass
class KeyFileSigner:
    """Signs locally with a private key loaded from disk (or in-memory)."""

    private_key: Ed25519PrivateKey | RSAPrivateKey
    pubkey_blob: bytes

    @classmethod
    def from_openssh_file(cls, path: Path, *, password: bytes | None = None) -> "KeyFileSigner":
        data = Path(path).read_bytes()
        key = serialization.load_ssh_private_key(data, password=password)
        return cls.from_key(key)

    @classmethod
    def from_key(cls, key: Ed25519PrivateKey | RSAPrivateKey) -> "KeyFileSigner":
        pub = key.public_key()
        if not isinstance(pub, (Ed25519PublicKey, RSAPublicKey)):
            raise ValueError("only ed25519 / rsa keys are supported")
        text = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode()
        blob = base64.b64decode(text.split()[1])
        # validate algorithm via the same path the server uses
        signing.parse_pubkey_blob(blob)
        return cls(private_key=key, pubkey_blob=blob)

    @property
    def fingerprint(self) -> str:
        return signing.fingerprint_pubkey_blob(self.pubkey_blob)

    def sign(self, data: bytes) -> bytes:
        if isinstance(self.private_key, Ed25519PrivateKey):
            raw = self.private_key.sign(data)
            return signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
        if isinstance(self.private_key, RSAPrivateKey):
            if self.private_key.key_size < constants.RSA_MIN_BITS:
                raise ValueError("RSA key too small")
            raw = self.private_key.sign(data, padding.PKCS1v15(), hashes.SHA512())
            return signing.ssh_string(b"rsa-sha2-512") + signing.ssh_string(raw)
        raise TypeError(type(self.private_key))


# --------------------------------------------------------------------------
# ssh-agent client
# --------------------------------------------------------------------------

_SSH_AGENTC_REQUEST_IDENTITIES = 11
_SSH_AGENT_IDENTITIES_ANSWER = 12
_SSH_AGENTC_SIGN_REQUEST = 13
_SSH_AGENT_SIGN_RESPONSE = 14
_SSH_AGENT_FAILURE = 5

_SSH_AGENT_RSA_SHA2_512 = 4


def _agent_send(sock: socket.socket, msg: bytes) -> bytes:
    sock.sendall(struct.pack(">I", len(msg)) + msg)
    hdr = _agent_recv_exact(sock, 4)
    (n,) = struct.unpack(">I", hdr)
    return _agent_recv_exact(sock, n)


def _agent_recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ConnectionError("ssh-agent disconnected")
        out.extend(chunk)
    return bytes(out)


def list_agent_keys(*, sock_path: str | None = None) -> list[bytes]:
    """Return the list of public-key blobs offered by the running agent.

    Raises ``RuntimeError`` if no agent socket is available.
    """
    sock_path = sock_path or os.environ.get("SSH_AUTH_SOCK")
    if not sock_path:
        raise RuntimeError("SSH_AUTH_SOCK is not set")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        resp = _agent_send(s, bytes([_SSH_AGENTC_REQUEST_IDENTITIES]))
    if not resp or resp[0] != _SSH_AGENT_IDENTITIES_ANSWER:
        raise RuntimeError("agent rejected identities request")
    rest = resp[1:]
    (count,) = struct.unpack(">I", rest[:4])
    rest = rest[4:]
    out: list[bytes] = []
    for _ in range(count):
        blob, rest = signing.read_ssh_string(rest)
        _comment, rest = signing.read_ssh_string(rest)
        out.append(blob)
    return out


@dataclass
class AgentSigner:
    pubkey_blob: bytes
    sock_path: str

    @classmethod
    def from_env(cls, *, fingerprint: str | None = None, sock_path: str | None = None) -> "AgentSigner":
        sp = sock_path or os.environ.get("SSH_AUTH_SOCK")
        if not sp:
            raise RuntimeError("SSH_AUTH_SOCK is not set")
        keys = list_agent_keys(sock_path=sp)
        if not keys:
            raise RuntimeError("ssh-agent has no keys loaded")
        if fingerprint is None:
            blob = keys[0]
        else:
            for blob in keys:
                if signing.fingerprint_pubkey_blob(blob) == fingerprint:
                    break
            else:
                raise RuntimeError(f"ssh-agent has no key with fingerprint {fingerprint}")
        return cls(pubkey_blob=blob, sock_path=sp)

    @property
    def fingerprint(self) -> str:
        return signing.fingerprint_pubkey_blob(self.pubkey_blob)

    def sign(self, data: bytes) -> bytes:
        # Determine flags based on key alg.
        alg, _ = signing.read_ssh_string(self.pubkey_blob)
        flags = 0
        if alg == b"ssh-rsa":
            flags = _SSH_AGENT_RSA_SHA2_512
        msg = (
            bytes([_SSH_AGENTC_SIGN_REQUEST])
            + signing.ssh_string(self.pubkey_blob)
            + signing.ssh_string(data)
            + struct.pack(">I", flags)
        )
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.sock_path)
            resp = _agent_send(s, msg)
        if not resp or resp[0] != _SSH_AGENT_SIGN_RESPONSE:
            raise RuntimeError("ssh-agent refused to sign")
        sig_wire, _ = signing.read_ssh_string(resp[1:])
        return sig_wire
