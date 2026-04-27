//! Verify SSH-wire signatures (the format `ssh-agent` produces, and the
//! ctl/server/worker exchange both for ctl→server requests and for the
//! per-task server→worker signing).
//!
//! Wire format: `string(alg) || string(raw_sig)`. Algorithm gating:
//!
//! - `ssh-ed25519` keys verify only `ssh-ed25519` signatures
//! - `ssh-rsa` keys verify only `rsa-sha2-512` signatures (raw `ssh-rsa`
//!   == SHA-1 is rejected even if the key supports RSA — that's a hard
//!   requirement from the design doc).

use ed25519_dalek::Verifier;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::traits::SignatureScheme;
use sha2::{Digest, Sha512};
use thiserror::Error;

use crate::pubkey::{parse_pubkey_blob, ParsedPubKey, PubKeyError};
use crate::wire;

#[derive(Debug, Error)]
pub enum SignatureVerifyError {
    #[error("malformed signature wire-format: {0}")]
    Malformed(String),
    #[error("signature alg {sig_alg:?} not allowed for {key_alg:?} key")]
    AlgMismatch {
        sig_alg: String,
        key_alg: &'static str,
    },
    #[error("signature did not verify: {0}")]
    BadSignature(String),
    #[error(transparent)]
    PubKey(#[from] PubKeyError),
}

/// Verify `signature_wire` over `message` using the given SSH wire pubkey blob.
pub fn verify_ssh_wire_signature(
    pubkey_blob: &[u8],
    signature_wire: &[u8],
    message: &[u8],
) -> Result<(), SignatureVerifyError> {
    let (alg_b, rest) = wire::read_ssh_string(signature_wire)
        .map_err(|e| SignatureVerifyError::Malformed(e.to_string()))?;
    let sig_alg = std::str::from_utf8(alg_b)
        .map_err(|_| SignatureVerifyError::Malformed("alg field is not utf-8".into()))?;
    let (raw_sig, _) = wire::read_ssh_string(rest)
        .map_err(|e| SignatureVerifyError::Malformed(e.to_string()))?;

    let pub_key = parse_pubkey_blob(pubkey_blob)?;
    match pub_key {
        ParsedPubKey::Ed25519 { key, .. } => {
            if sig_alg != "ssh-ed25519" {
                return Err(SignatureVerifyError::AlgMismatch {
                    sig_alg: sig_alg.to_owned(),
                    key_alg: "ssh-ed25519",
                });
            }
            if raw_sig.len() != 64 {
                return Err(SignatureVerifyError::Malformed(format!(
                    "ed25519 signature must be 64 bytes (got {})",
                    raw_sig.len()
                )));
            }
            let sig_bytes: [u8; 64] = raw_sig.try_into().expect("len checked above");
            let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            key.verify(message, &sig)
                .map_err(|e| SignatureVerifyError::BadSignature(e.to_string()))
        }
        ParsedPubKey::Rsa { key, .. } => {
            if sig_alg != "rsa-sha2-512" {
                return Err(SignatureVerifyError::AlgMismatch {
                    sig_alg: sig_alg.to_owned(),
                    key_alg: "ssh-rsa",
                });
            }
            let scheme = Pkcs1v15Sign::new::<Sha512>();
            let hashed = Sha512::digest(message);
            scheme
                .verify(&key, &hashed, raw_sig)
                .map_err(|e| SignatureVerifyError::BadSignature(e.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::ssh_string;
    use ed25519_dalek::{Signer, SigningKey};

    fn ed25519_signing_key() -> SigningKey {
        // Deterministic test key.
        SigningKey::from_bytes(&[42u8; 32])
    }

    fn ed25519_pub_blob(sk: &SigningKey) -> Vec<u8> {
        let mut blob = ssh_string(b"ssh-ed25519");
        blob.extend(ssh_string(sk.verifying_key().as_bytes()));
        blob
    }

    fn ed25519_sig_wire(sk: &SigningKey, msg: &[u8]) -> Vec<u8> {
        let raw = sk.sign(msg).to_bytes();
        let mut wire = ssh_string(b"ssh-ed25519");
        wire.extend(ssh_string(&raw));
        wire
    }

    #[test]
    fn ed25519_round_trip() {
        let sk = ed25519_signing_key();
        let blob = ed25519_pub_blob(&sk);
        let msg = b"canonical request bytes";
        let sig = ed25519_sig_wire(&sk, msg);
        verify_ssh_wire_signature(&blob, &sig, msg).expect("happy path");
    }

    #[test]
    fn ed25519_rejects_tampered_message() {
        let sk = ed25519_signing_key();
        let blob = ed25519_pub_blob(&sk);
        let sig = ed25519_sig_wire(&sk, b"original");
        let err = verify_ssh_wire_signature(&blob, &sig, b"tampered").unwrap_err();
        assert!(matches!(err, SignatureVerifyError::BadSignature(_)));
    }

    #[test]
    fn ed25519_alg_mismatch_in_signature() {
        // Wrap an ed25519 raw sig with the wrong algorithm name.
        let sk = ed25519_signing_key();
        let blob = ed25519_pub_blob(&sk);
        let raw = sk.sign(b"x").to_bytes();
        let mut bad_sig = ssh_string(b"rsa-sha2-512"); // wrong alg
        bad_sig.extend(ssh_string(&raw));
        let err = verify_ssh_wire_signature(&blob, &bad_sig, b"x").unwrap_err();
        assert!(
            matches!(err, SignatureVerifyError::AlgMismatch { .. }),
            "expected AlgMismatch, got {err:?}"
        );
    }

    #[test]
    fn ed25519_short_signature_rejected() {
        let sk = ed25519_signing_key();
        let blob = ed25519_pub_blob(&sk);
        let mut short_sig = ssh_string(b"ssh-ed25519");
        short_sig.extend(ssh_string(&[0u8; 10])); // not 64 bytes
        let err = verify_ssh_wire_signature(&blob, &short_sig, b"x").unwrap_err();
        assert!(matches!(err, SignatureVerifyError::Malformed(_)));
    }

    #[test]
    fn malformed_wire_truncated() {
        let sk = ed25519_signing_key();
        let blob = ed25519_pub_blob(&sk);
        let err = verify_ssh_wire_signature(&blob, &[0u8, 0, 0, 5, 1, 2], b"x").unwrap_err();
        assert!(matches!(err, SignatureVerifyError::Malformed(_)));
    }
}
