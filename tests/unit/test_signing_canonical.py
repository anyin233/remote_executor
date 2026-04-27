"""Canonical string, SSH wire helpers, and fingerprint tests.

These primitives live in ``remote_executor.shared.signing`` so that ctl (signer)
and server (verifier) compute identical bytes.
"""

from __future__ import annotations

import base64
import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key

from remote_executor.shared import signing


class TestCanonicalString:
    def test_empty_body_uses_zero_hash(self) -> None:
        out = signing.canonical_string("GET", "/v1/workers", 1700000000, "abc", b"")
        text = out.decode()
        lines = text.split("\n")
        assert lines[0] == "RE-V1"
        assert lines[1] == "GET"
        assert lines[2] == "/v1/workers"
        assert lines[3] == "1700000000"
        assert lines[4] == "abc"
        assert lines[5] == "0" * 64
        # trailing newline after last field
        assert text.endswith("\n")

    def test_body_hash_is_sha256_hex(self) -> None:
        body = b'{"hello":"world"}'
        out = signing.canonical_string("POST", "/v1/tasks", 1700000000, "n1", body)
        expected = hashlib.sha256(body).hexdigest()
        assert expected in out.decode()

    def test_method_uppercased(self) -> None:
        out = signing.canonical_string("post", "/p", 1, "n", b"")
        assert b"\nPOST\n" in out

    def test_path_with_query_preserved(self) -> None:
        out = signing.canonical_string("GET", "/v1/tasks/x/log?since_seq=5", 1, "n", b"")
        assert b"/v1/tasks/x/log?since_seq=5" in out


class TestSSHWire:
    def test_string_round_trip(self) -> None:
        for s in [b"", b"a", b"ssh-ed25519", b"\x00\x01\x02"]:
            buf = signing.ssh_string(s)
            out, rest = signing.read_ssh_string(buf)
            assert out == s
            assert rest == b""

    def test_read_ssh_string_partial(self) -> None:
        buf = signing.ssh_string(b"alg") + signing.ssh_string(b"sig")
        s1, rest = signing.read_ssh_string(buf)
        s2, rest2 = signing.read_ssh_string(rest)
        assert s1 == b"alg"
        assert s2 == b"sig"
        assert rest2 == b""

    def test_read_ssh_string_truncated(self) -> None:
        with pytest.raises(ValueError):
            signing.read_ssh_string(b"\x00\x00\x00\x10short")


class TestFingerprint:
    def test_ed25519_fingerprint_matches_openssh(self) -> None:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        ssh_pub = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        )
        # Format: "ssh-ed25519 <base64> [comment]"
        b64 = ssh_pub.split()[1]
        blob = base64.b64decode(b64)
        expected_digest = hashlib.sha256(blob).digest()
        expected_fp = "SHA256:" + base64.b64encode(expected_digest).rstrip(b"=").decode()

        fp = signing.fingerprint_pubkey_blob(blob)
        assert fp == expected_fp

    def test_rsa_fingerprint_round_trip(self) -> None:
        priv = generate_private_key(public_exponent=65537, key_size=3072)
        pub = priv.public_key()
        ssh_pub = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        )
        b64 = ssh_pub.split()[1]
        blob = base64.b64decode(b64)
        fp = signing.fingerprint_pubkey_blob(blob)
        assert fp.startswith("SHA256:")
        # length: 32 bytes -> 43 chars no padding
        assert len(fp) == len("SHA256:") + 43


class TestParsePubkey:
    def test_parse_ed25519_blob(self) -> None:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        ssh_pub_text = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode()
        # blob is base64 of SSH wire format
        b64 = ssh_pub_text.split()[1]
        blob = base64.b64decode(b64)

        parsed = signing.parse_pubkey_blob(blob)
        assert parsed.alg == "ssh-ed25519"
        # Verify the parsed key matches by signing & verifying
        msg = b"hello"
        sig = priv.sign(msg)
        parsed.verify_raw(sig, msg)

    def test_parse_rsa_blob(self) -> None:
        priv = generate_private_key(public_exponent=65537, key_size=3072)
        pub = priv.public_key()
        text = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode()
        blob = base64.b64decode(text.split()[1])
        parsed = signing.parse_pubkey_blob(blob)
        assert parsed.alg == "ssh-rsa"  # the wire alg is ssh-rsa even for sha2-512 sigs
        # rsa-sha2-512 sig
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        msg = b"hello"
        sig = priv.sign(msg, padding.PKCS1v15(), hashes.SHA512())
        parsed.verify_raw(sig, msg, sig_alg="rsa-sha2-512")

    def test_reject_dss(self) -> None:
        # Construct a fake ssh-dss blob: just the alg string
        blob = signing.ssh_string(b"ssh-dss") + b"\x00" * 4
        with pytest.raises(signing.UnsupportedKeyAlgorithm):
            signing.parse_pubkey_blob(blob)

    def test_reject_ssh_rsa_sha1(self) -> None:
        priv = generate_private_key(public_exponent=65537, key_size=3072)
        pub = priv.public_key()
        text = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode()
        blob = base64.b64decode(text.split()[1])
        parsed = signing.parse_pubkey_blob(blob)
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        msg = b"hi"
        sig = priv.sign(msg, padding.PKCS1v15(), hashes.SHA1())  # noqa: S303
        with pytest.raises(signing.UnsupportedKeyAlgorithm):
            parsed.verify_raw(sig, msg, sig_alg="ssh-rsa")

    def test_reject_short_rsa(self) -> None:
        priv = generate_private_key(public_exponent=65537, key_size=2048)
        pub = priv.public_key()
        text = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode()
        blob = base64.b64decode(text.split()[1])
        with pytest.raises(signing.UnsupportedKeyAlgorithm):
            signing.parse_pubkey_blob(blob)


class TestVerifySSHWireSignature:
    def test_ed25519_round_trip(self) -> None:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        text = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode()
        blob = base64.b64decode(text.split()[1])

        msg = b"canonical-bytes"
        raw_sig = priv.sign(msg)
        wire_sig = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw_sig)

        signing.verify_ssh_wire_signature(pubkey_blob=blob, signature_wire=wire_sig, message=msg)

    def test_rejects_tampered_message(self) -> None:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        text = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode()
        blob = base64.b64decode(text.split()[1])

        msg = b"abc"
        raw_sig = priv.sign(msg)
        wire_sig = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(raw_sig)
        with pytest.raises(signing.SignatureVerifyError):
            signing.verify_ssh_wire_signature(pubkey_blob=blob, signature_wire=wire_sig, message=b"abd")

    def test_alg_mismatch(self) -> None:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        text = pub.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode()
        blob = base64.b64decode(text.split()[1])
        msg = b"abc"
        raw_sig = priv.sign(msg)
        wire_sig = signing.ssh_string(b"rsa-sha2-512") + signing.ssh_string(raw_sig)
        with pytest.raises(signing.SignatureVerifyError):
            signing.verify_ssh_wire_signature(pubkey_blob=blob, signature_wire=wire_sig, message=msg)
