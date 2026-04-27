"""Tests for server/auth.py: password, TOTP, session, signature verification."""

from __future__ import annotations

import base64
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pyotp
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_executor.server import auth, db
from remote_executor.shared import signing


@pytest.fixture
def conn(tmp_path: Path):
    c = db.connect(tmp_path / "re.sqlite")
    db.bootstrap(c)
    yield c
    c.close()


def _gen_ed25519():
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    text = pub.public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    ).decode()
    blob = base64.b64decode(text.split()[1])
    return priv, blob


class TestPassword:
    def test_hash_and_verify(self) -> None:
        h = auth.hash_password("hunter2")
        assert auth.verify_password("hunter2", h) is True
        assert auth.verify_password("wrong", h) is False

    def test_hash_uses_argon2(self) -> None:
        h = auth.hash_password("x")
        assert h.startswith("$argon2id$")


class TestTOTP:
    def test_generate_secret_is_base32(self) -> None:
        s = auth.generate_totp_secret()
        # base32 decodable
        base64.b32decode(s)

    def test_verify_current_code(self) -> None:
        s = auth.generate_totp_secret()
        code = pyotp.TOTP(s).now()
        assert auth.verify_totp(s, code) is True

    def test_verify_wrong_code(self) -> None:
        s = auth.generate_totp_secret()
        assert auth.verify_totp(s, "000000") is False

    def test_verify_window(self) -> None:
        # at t=now: code n0 valid; n0 also valid one step earlier (±1)
        s = auth.generate_totp_secret()
        totp = pyotp.TOTP(s)
        now = int(time.time())
        # generate the code that was valid 30s ago — should still verify (±1 window)
        prev_code = totp.at(now - 30)
        assert auth.verify_totp(s, prev_code) is True


class TestRecoveryCodes:
    def test_generate_and_verify_consume(self) -> None:
        codes, hashes = auth.generate_recovery_codes(n=5)
        assert len(codes) == 5
        assert len(hashes) == 5
        ok, remaining = auth.consume_recovery_code(codes[2], hashes)
        assert ok is True
        assert len(remaining) == 4
        # used hash is gone
        assert all(h != hashes[2] for h in remaining)
        # second consumption fails
        ok2, _ = auth.consume_recovery_code(codes[2], remaining)
        assert ok2 is False


class TestSessionToken:
    def test_issue_and_verify(self, conn) -> None:
        # create user
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("alice", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid

        token, expires = auth.issue_session(
            conn, user_id=uid, fingerprint="SHA256:fp", ttl=timedelta(hours=1)
        )
        assert isinstance(token, str) and len(token) >= 32
        sess = auth.lookup_session(conn, token)
        assert sess is not None
        assert sess.user_id == uid
        assert sess.fingerprint == "SHA256:fp"
        assert sess.expires_at > datetime.now(timezone.utc)

    def test_revoke_session(self, conn) -> None:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        token, _ = auth.issue_session(
            conn, user_id=cur.lastrowid, fingerprint="x", ttl=timedelta(hours=1)
        )
        auth.revoke_session(conn, token)
        assert auth.lookup_session(conn, token) is None

    def test_expired_session_returns_none(self, conn) -> None:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        token, _ = auth.issue_session(
            conn, user_id=cur.lastrowid, fingerprint="x", ttl=timedelta(seconds=-1)
        )
        assert auth.lookup_session(conn, token) is None


class TestChallenge:
    def test_issue_and_consume_once(self, conn) -> None:
        ch = auth.issue_challenge(conn)
        assert len(ch.challenge) >= 16
        # first consume succeeds
        assert auth.consume_challenge(conn, ch.challenge) is True
        # second consume fails
        assert auth.consume_challenge(conn, ch.challenge) is False

    def test_expired_challenge_rejected(self, conn) -> None:
        ch = auth.issue_challenge(conn, ttl_sec=-1)
        assert auth.consume_challenge(conn, ch.challenge) is False


class TestNonceCache:
    def test_first_use_ok_replay_rejected(self, conn) -> None:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        n = "abc"
        assert auth.consume_nonce(conn, user_id=uid, nonce=n, ttl_sec=300) is True
        assert auth.consume_nonce(conn, user_id=uid, nonce=n, ttl_sec=300) is False

    def test_purge_expired(self, conn) -> None:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        auth.consume_nonce(conn, user_id=uid, nonce="old", ttl_sec=-1)
        auth.purge_expired_nonces(conn)
        # after purge, the old nonce can be reused (irrelevant for security since 5min has passed)
        assert auth.consume_nonce(conn, user_id=uid, nonce="old", ttl_sec=300) is True


class TestSignedRequestVerify:
    def test_happy_path(self, conn) -> None:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("alice", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        priv, blob = _gen_ed25519()
        fp = signing.fingerprint_pubkey_blob(blob)
        conn.execute(
            "INSERT INTO user_pubkeys (user_id, fingerprint, alg, pubkey_blob, label, added_at)"
            " VALUES (?,?,?,?,?,?)",
            (uid, fp, "ssh-ed25519", blob, "test", "2026-01-01T00:00:00Z"),
        )
        token, _ = auth.issue_session(
            conn, user_id=uid, fingerprint=fp, ttl=timedelta(hours=1)
        )

        body = b'{"foo":1}'
        ts = int(time.time())
        nonce = secrets.token_urlsafe(16)
        msg = signing.canonical_string("POST", "/v1/tasks", ts, nonce, body)
        sig_wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(priv.sign(msg))
        sig_b64 = base64.b64encode(sig_wire).decode()

        sess = auth.verify_signed_request(
            conn,
            session_token=token,
            method="POST",
            path="/v1/tasks",
            timestamp=ts,
            nonce=nonce,
            key_fingerprint=fp,
            signature_b64=sig_b64,
            body=body,
        )
        assert sess.user_id == uid

    def test_clock_skew_rejected(self, conn) -> None:
        priv, blob = _gen_ed25519()
        fp = signing.fingerprint_pubkey_blob(blob)
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        conn.execute(
            "INSERT INTO user_pubkeys (user_id, fingerprint, alg, pubkey_blob, label, added_at)"
            " VALUES (?,?,?,?,?,?)",
            (uid, fp, "ssh-ed25519", blob, None, "2026-01-01T00:00:00Z"),
        )
        token, _ = auth.issue_session(conn, user_id=uid, fingerprint=fp, ttl=timedelta(hours=1))

        bad_ts = int(time.time()) - 999
        nonce = "n1"
        msg = signing.canonical_string("GET", "/p", bad_ts, nonce, b"")
        sig_wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(priv.sign(msg))
        sig_b64 = base64.b64encode(sig_wire).decode()

        with pytest.raises(auth.AuthError) as ei:
            auth.verify_signed_request(
                conn,
                session_token=token,
                method="GET",
                path="/p",
                timestamp=bad_ts,
                nonce=nonce,
                key_fingerprint=fp,
                signature_b64=sig_b64,
                body=b"",
            )
        assert ei.value.reason == "clock_skew"

    def test_replay_rejected(self, conn) -> None:
        priv, blob = _gen_ed25519()
        fp = signing.fingerprint_pubkey_blob(blob)
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        conn.execute(
            "INSERT INTO user_pubkeys (user_id, fingerprint, alg, pubkey_blob, label, added_at)"
            " VALUES (?,?,?,?,?,?)",
            (uid, fp, "ssh-ed25519", blob, None, "2026-01-01T00:00:00Z"),
        )
        token, _ = auth.issue_session(conn, user_id=uid, fingerprint=fp, ttl=timedelta(hours=1))

        ts = int(time.time())
        nonce = "n1"
        msg = signing.canonical_string("GET", "/p", ts, nonce, b"")
        sig_wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(priv.sign(msg))
        sig_b64 = base64.b64encode(sig_wire).decode()

        kw = dict(
            session_token=token,
            method="GET",
            path="/p",
            timestamp=ts,
            nonce=nonce,
            key_fingerprint=fp,
            signature_b64=sig_b64,
            body=b"",
        )
        auth.verify_signed_request(conn, **kw)  # first ok
        with pytest.raises(auth.AuthError) as ei:
            auth.verify_signed_request(conn, **kw)
        assert ei.value.reason == "replay"

    def test_fp_mismatch_rejected(self, conn) -> None:
        priv, blob = _gen_ed25519()
        fp = signing.fingerprint_pubkey_blob(blob)
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        conn.execute(
            "INSERT INTO user_pubkeys (user_id, fingerprint, alg, pubkey_blob, label, added_at)"
            " VALUES (?,?,?,?,?,?)",
            (uid, fp, "ssh-ed25519", blob, None, "2026-01-01T00:00:00Z"),
        )
        # session bound to a *different* fp
        token, _ = auth.issue_session(
            conn, user_id=uid, fingerprint="SHA256:other", ttl=timedelta(hours=1)
        )
        ts = int(time.time())
        nonce = "n1"
        msg = signing.canonical_string("GET", "/p", ts, nonce, b"")
        sig_wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(priv.sign(msg))
        sig_b64 = base64.b64encode(sig_wire).decode()

        with pytest.raises(auth.AuthError) as ei:
            auth.verify_signed_request(
                conn,
                session_token=token,
                method="GET",
                path="/p",
                timestamp=ts,
                nonce=nonce,
                key_fingerprint=fp,
                signature_b64=sig_b64,
                body=b"",
            )
        assert ei.value.reason == "fp_session_mismatch"

    def test_revoked_key_rejected(self, conn) -> None:
        priv, blob = _gen_ed25519()
        fp = signing.fingerprint_pubkey_blob(blob)
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        conn.execute(
            "INSERT INTO user_pubkeys (user_id, fingerprint, alg, pubkey_blob, label, added_at,"
            " revoked_at) VALUES (?,?,?,?,?,?,?)",
            (uid, fp, "ssh-ed25519", blob, None, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"),
        )
        token, _ = auth.issue_session(conn, user_id=uid, fingerprint=fp, ttl=timedelta(hours=1))
        ts = int(time.time())
        nonce = "n1"
        msg = signing.canonical_string("GET", "/p", ts, nonce, b"")
        sig_wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(priv.sign(msg))
        sig_b64 = base64.b64encode(sig_wire).decode()
        with pytest.raises(auth.AuthError) as ei:
            auth.verify_signed_request(
                conn,
                session_token=token,
                method="GET",
                path="/p",
                timestamp=ts,
                nonce=nonce,
                key_fingerprint=fp,
                signature_b64=sig_b64,
                body=b"",
            )
        assert ei.value.reason == "revoked_fp"

    def test_bad_sig_rejected(self, conn) -> None:
        priv, blob = _gen_ed25519()
        fp = signing.fingerprint_pubkey_blob(blob)
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        conn.execute(
            "INSERT INTO user_pubkeys (user_id, fingerprint, alg, pubkey_blob, label, added_at)"
            " VALUES (?,?,?,?,?,?)",
            (uid, fp, "ssh-ed25519", blob, None, "2026-01-01T00:00:00Z"),
        )
        token, _ = auth.issue_session(conn, user_id=uid, fingerprint=fp, ttl=timedelta(hours=1))
        ts = int(time.time())
        nonce = "n1"
        msg = signing.canonical_string("GET", "/p", ts, nonce, b"")
        sig_wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(priv.sign(b"DIFFERENT"))
        sig_b64 = base64.b64encode(sig_wire).decode()
        with pytest.raises(auth.AuthError) as ei:
            auth.verify_signed_request(
                conn,
                session_token=token,
                method="GET",
                path="/p",
                timestamp=ts,
                nonce=nonce,
                key_fingerprint=fp,
                signature_b64=sig_b64,
                body=b"",
            )
        assert ei.value.reason == "bad_sig"
        # silence unused-msg warning
        del msg

    def test_unknown_fp_rejected(self, conn) -> None:
        priv, blob = _gen_ed25519()
        fp = signing.fingerprint_pubkey_blob(blob)
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_secret_enc, created_at)"
            " VALUES (?,?,?,?)",
            ("u", "h", "s", "2026-01-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        # do NOT register the pubkey
        token, _ = auth.issue_session(conn, user_id=uid, fingerprint=fp, ttl=timedelta(hours=1))
        ts = int(time.time())
        nonce = "n1"
        msg = signing.canonical_string("GET", "/p", ts, nonce, b"")
        sig_wire = signing.ssh_string(b"ssh-ed25519") + signing.ssh_string(priv.sign(msg))
        sig_b64 = base64.b64encode(sig_wire).decode()
        with pytest.raises(auth.AuthError) as ei:
            auth.verify_signed_request(
                conn,
                session_token=token,
                method="GET",
                path="/p",
                timestamp=ts,
                nonce=nonce,
                key_fingerprint=fp,
                signature_b64=sig_b64,
                body=b"",
            )
        assert ei.value.reason == "unknown_fp"

    def test_invalid_session_rejected(self, conn) -> None:
        with pytest.raises(auth.AuthError) as ei:
            auth.verify_signed_request(
                conn,
                session_token="totally-bogus",
                method="GET",
                path="/p",
                timestamp=int(time.time()),
                nonce="n",
                key_fingerprint="SHA256:zz",
                signature_b64="",
                body=b"",
            )
        assert ei.value.reason == "no_session"
