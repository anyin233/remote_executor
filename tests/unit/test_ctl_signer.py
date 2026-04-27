"""Tests for ctl signers."""

from __future__ import annotations

import os
import socket
import struct
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key

from remote_executor.ctl import signer as ctlsigner
from remote_executor.shared import signing


def _ed25519_pem(tmp_path: Path) -> Path:
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    )
    p = tmp_path / "id_ed25519"
    p.write_bytes(pem)
    return p


def test_keyfile_signer_ed25519(tmp_path: Path) -> None:
    p = _ed25519_pem(tmp_path)
    s = ctlsigner.KeyFileSigner.from_openssh_file(p)
    assert s.fingerprint.startswith("SHA256:")

    msg = b"hello"
    wire = s.sign(msg)
    signing.verify_ssh_wire_signature(
        pubkey_blob=s.pubkey_blob, signature_wire=wire, message=msg
    )


def test_keyfile_signer_rsa(tmp_path: Path) -> None:
    priv = generate_private_key(public_exponent=65537, key_size=3072)
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    )
    p = tmp_path / "id_rsa"
    p.write_bytes(pem)
    s = ctlsigner.KeyFileSigner.from_openssh_file(p)
    msg = b"abc"
    wire = s.sign(msg)
    signing.verify_ssh_wire_signature(
        pubkey_blob=s.pubkey_blob, signature_wire=wire, message=msg
    )


# --------------------------------------------------------------------------
# Fake ssh-agent over Unix socket
# --------------------------------------------------------------------------


class _FakeAgent:
    def __init__(self, priv: Ed25519PrivateKey, sock_path: str):
        self.priv = priv
        self.pub_blob = _pub_blob(priv)
        self.sock_path = sock_path
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(self.sock_path)
            srv.listen(8)
            srv.settimeout(0.5)
            while not self._stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                with conn:
                    try:
                        self._handle(conn)
                    except Exception:
                        return

    def _handle(self, conn: socket.socket) -> None:
        while True:
            hdr = conn.recv(4)
            if not hdr:
                return
            (n,) = struct.unpack(">I", hdr)
            body = b""
            while len(body) < n:
                chunk = conn.recv(n - len(body))
                if not chunk:
                    return
                body += chunk
            t = body[0]
            rest = body[1:]
            if t == ctlsigner._SSH_AGENTC_REQUEST_IDENTITIES:
                payload = (
                    bytes([ctlsigner._SSH_AGENT_IDENTITIES_ANSWER])
                    + struct.pack(">I", 1)
                    + signing.ssh_string(self.pub_blob)
                    + signing.ssh_string(b"comment")
                )
                conn.sendall(struct.pack(">I", len(payload)) + payload)
            elif t == ctlsigner._SSH_AGENTC_SIGN_REQUEST:
                blob, rest = signing.read_ssh_string(rest)
                data, rest = signing.read_ssh_string(rest)
                # flags ignored for ed25519
                raw = self.priv.sign(data)
                wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw)
                payload = (
                    bytes([ctlsigner._SSH_AGENT_SIGN_RESPONSE])
                    + signing.ssh_string(wire)
                )
                conn.sendall(struct.pack(">I", len(payload)) + payload)
            else:
                payload = bytes([ctlsigner._SSH_AGENT_FAILURE])
                conn.sendall(struct.pack(">I", len(payload)) + payload)
                return

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)


def _pub_blob(priv: Ed25519PrivateKey) -> bytes:
    import base64

    pub = priv.public_key()
    text = pub.public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    ).decode()
    return base64.b64decode(text.split()[1])


@pytest.fixture
def fake_agent(tmp_path: Path):
    sock_path = str(tmp_path / "agent.sock")
    priv = Ed25519PrivateKey.generate()
    a = _FakeAgent(priv, sock_path)
    a.start()
    # wait for socket to come up
    import time

    for _ in range(20):
        if os.path.exists(sock_path):
            break
        time.sleep(0.05)
    yield a
    a.stop()


def test_agent_signer_lists_and_signs(fake_agent) -> None:
    keys = ctlsigner.list_agent_keys(sock_path=fake_agent.sock_path)
    assert keys == [fake_agent.pub_blob]

    s = ctlsigner.AgentSigner.from_env(sock_path=fake_agent.sock_path)
    msg = b"ping"
    wire = s.sign(msg)
    signing.verify_ssh_wire_signature(
        pubkey_blob=fake_agent.pub_blob, signature_wire=wire, message=msg
    )
