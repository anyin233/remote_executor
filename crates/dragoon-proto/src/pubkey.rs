//! SSH public-key parsing + fingerprint computation.
//!
//! Mirrors `signing.parse_pubkey_blob` and `signing.fingerprint_pubkey_blob`
//! in the Python tree.

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use rsa::{traits::PublicKeyParts, BigUint, RsaPublicKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{constants, wire};

/// Errors that can come out of [`parse_pubkey_blob`].
#[derive(Debug, Error)]
pub enum PubKeyError {
    #[error("unsupported key algorithm: {0:?}")]
    UnsupportedAlgorithm(String),
    #[error("malformed pubkey blob: {0}")]
    Malformed(#[from] wire::WireError),
    #[error("ed25519 raw key must be 32 bytes (got {0})")]
    BadEd25519Length(usize),
    #[error("ed25519 verifying-key construction failed: {0}")]
    Ed25519Construct(String),
    #[error("rsa key too small: {actual} < {minimum}")]
    RsaTooSmall { actual: u32, minimum: u32 },
    #[error("invalid rsa parameters: {0}")]
    BadRsa(String),
}

/// Parsed SSH public-key blob, ready for signature verification.
#[derive(Debug, Clone)]
pub enum ParsedPubKey {
    Ed25519 {
        key: Ed25519VerifyingKey,
        blob: Vec<u8>,
    },
    Rsa {
        key: RsaPublicKey,
        blob: Vec<u8>,
    },
}

impl ParsedPubKey {
    /// SSH wire algorithm string of the *key* (the *signature*'s alg may
    /// differ — e.g. `ssh-rsa` keys can produce `rsa-sha2-512` sigs).
    pub fn alg(&self) -> &'static str {
        match self {
            Self::Ed25519 { .. } => "ssh-ed25519",
            Self::Rsa { .. } => "ssh-rsa",
        }
    }

    /// The original SSH wire blob, useful for re-fingerprinting.
    pub fn blob(&self) -> &[u8] {
        match self {
            Self::Ed25519 { blob, .. } | Self::Rsa { blob, .. } => blob,
        }
    }
}

/// OpenSSH-compatible `SHA256:<base64-no-pad>` fingerprint.
pub fn fingerprint_pubkey_blob(blob: &[u8]) -> String {
    let digest = Sha256::digest(blob);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

/// Parse a raw SSH public-key blob (the bytes you'd `base64`-decode from
/// an OpenSSH `id_*.pub` file). Reject unsupported algorithms and weak RSA.
pub fn parse_pubkey_blob(blob: &[u8]) -> Result<ParsedPubKey, PubKeyError> {
    let (alg_b, rest) = wire::read_ssh_string(blob)?;
    let alg = std::str::from_utf8(alg_b)
        .map_err(|_| PubKeyError::UnsupportedAlgorithm(format!("{alg_b:x?}")))?;

    match alg {
        "ssh-ed25519" => {
            let (raw, _) = wire::read_ssh_string(rest)?;
            if raw.len() != 32 {
                return Err(PubKeyError::BadEd25519Length(raw.len()));
            }
            let mut key_bytes = [0u8; 32];
            key_bytes.copy_from_slice(raw);
            let key = Ed25519VerifyingKey::from_bytes(&key_bytes)
                .map_err(|e| PubKeyError::Ed25519Construct(e.to_string()))?;
            Ok(ParsedPubKey::Ed25519 {
                key,
                blob: blob.to_vec(),
            })
        }
        "ssh-rsa" => {
            let (e_bytes, rest2) = wire::read_ssh_mpint(rest)?;
            let (n_bytes, _) = wire::read_ssh_mpint(rest2)?;
            let e = BigUint::from_bytes_be(&e_bytes);
            let n = BigUint::from_bytes_be(&n_bytes);
            let key = RsaPublicKey::new(n, e).map_err(|e| PubKeyError::BadRsa(e.to_string()))?;
            // size() returns bytes; multiply by 8 for bits
            let bits = u32::try_from(key.size())
                .map_err(|_| PubKeyError::BadRsa("rsa key too large to size".into()))?
                .saturating_mul(8);
            if bits < constants::RSA_MIN_BITS {
                return Err(PubKeyError::RsaTooSmall {
                    actual: bits,
                    minimum: constants::RSA_MIN_BITS,
                });
            }
            Ok(ParsedPubKey::Rsa {
                key,
                blob: blob.to_vec(),
            })
        }
        other => Err(PubKeyError::UnsupportedAlgorithm(other.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::ssh_string;
    use ed25519_dalek::SigningKey;
    use rsa::{traits::PublicKeyParts, RsaPrivateKey};

    fn make_ed25519_blob(raw: &[u8]) -> Vec<u8> {
        let mut blob = ssh_string(b"ssh-ed25519");
        blob.extend(ssh_string(raw));
        blob
    }

    fn real_ed25519_pub_blob() -> Vec<u8> {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        make_ed25519_blob(sk.verifying_key().as_bytes())
    }

    #[test]
    fn fingerprint_format() {
        let fp = fingerprint_pubkey_blob(&real_ed25519_pub_blob());
        assert!(fp.starts_with("SHA256:"));
        assert_eq!(fp.len(), "SHA256:".len() + 43);
    }

    #[test]
    fn fingerprint_changes_with_input() {
        let a = fingerprint_pubkey_blob(&make_ed25519_blob(
            SigningKey::from_bytes(&[1u8; 32])
                .verifying_key()
                .as_bytes(),
        ));
        let b = fingerprint_pubkey_blob(&make_ed25519_blob(
            SigningKey::from_bytes(&[2u8; 32])
                .verifying_key()
                .as_bytes(),
        ));
        assert_ne!(a, b);
    }

    #[test]
    fn parse_ed25519_blob_roundtrip() {
        let blob = real_ed25519_pub_blob();
        let parsed = parse_pubkey_blob(&blob).unwrap();
        assert_eq!(parsed.alg(), "ssh-ed25519");
        assert_eq!(parsed.blob(), blob.as_slice());
    }

    #[test]
    fn parse_ed25519_wrong_length_rejected() {
        let mut blob = ssh_string(b"ssh-ed25519");
        blob.extend(ssh_string(b"too-short"));
        assert!(matches!(
            parse_pubkey_blob(&blob),
            Err(PubKeyError::BadEd25519Length(_))
        ));
    }

    #[test]
    fn parse_unsupported_algorithm_rejected() {
        // ssh-dss is on the rejection list per design §7.2.
        let blob = ssh_string(b"ssh-dss");
        let err = parse_pubkey_blob(&blob).unwrap_err();
        assert!(matches!(err, PubKeyError::UnsupportedAlgorithm(_)));
    }

    fn ssh_rsa_blob_from_key(key: &RsaPrivateKey) -> Vec<u8> {
        let pub_key = key.to_public_key();
        let e = pub_key.e().to_bytes_be();
        let n = pub_key.n().to_bytes_be();
        // SSH mpint encoding: prepend 0x00 if the high bit is set so the
        // two's-complement representation stays unambiguous.
        let mp = |raw: Vec<u8>| {
            let mut out = Vec::with_capacity(raw.len() + 1);
            if raw.first().is_some_and(|b| *b & 0x80 != 0) {
                out.push(0x00);
            }
            out.extend(raw);
            ssh_string(&out)
        };
        let mut blob = ssh_string(b"ssh-rsa");
        blob.extend(mp(e));
        blob.extend(mp(n));
        blob
    }

    #[test]
    fn parse_short_rsa_rejected() {
        // Generate a real 2048-bit key (>= the smallest size rsa-0.9 will
        // construct) and assert it's rejected by our 3072-bit floor.
        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
        let blob = ssh_rsa_blob_from_key(&key);
        let err = parse_pubkey_blob(&blob).unwrap_err();
        assert!(
            matches!(err, PubKeyError::RsaTooSmall { .. }),
            "expected RsaTooSmall, got {err:?}"
        );
    }

    #[test]
    fn parse_3072_rsa_accepted() {
        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 3072).expect("rsa keygen");
        let blob = ssh_rsa_blob_from_key(&key);
        let parsed = parse_pubkey_blob(&blob).expect("3072-bit rsa is accepted");
        assert_eq!(parsed.alg(), "ssh-rsa");
    }
}
