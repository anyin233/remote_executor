//! SSH public-key fingerprint computation.
//!
//! Mirrors `signing.fingerprint_pubkey_blob` in the Python tree:
//! `SHA256:<base64-no-pad>(SHA256(blob))` where `blob` is the raw SSH wire
//! public-key blob (i.e. what `ssh-keygen -lf <key.pub>` works on after
//! base64-decoding the pubkey field).

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use sha2::{Digest, Sha256};

/// OpenSSH-compatible `SHA256:<base64-no-pad>` fingerprint.
pub fn fingerprint_pubkey_blob(blob: &[u8]) -> String {
    let digest = Sha256::digest(blob);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::ssh_string;

    fn make_ed25519_blob(raw: &[u8]) -> Vec<u8> {
        let mut blob = ssh_string(b"ssh-ed25519");
        blob.extend(ssh_string(raw));
        blob
    }

    #[test]
    fn fingerprint_format() {
        let fp = fingerprint_pubkey_blob(&make_ed25519_blob(&[0u8; 32]));
        assert!(fp.starts_with("SHA256:"));
        // 32-byte sha256 -> 43 base64-no-pad chars
        assert_eq!(fp.len(), "SHA256:".len() + 43);
    }

    #[test]
    fn fingerprint_changes_with_input() {
        let a = fingerprint_pubkey_blob(&make_ed25519_blob(&[0u8; 32]));
        let b = fingerprint_pubkey_blob(&make_ed25519_blob(&[1u8; 32]));
        assert_ne!(a, b);
    }
}
