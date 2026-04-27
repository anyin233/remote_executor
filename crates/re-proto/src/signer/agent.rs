//! ssh-agent client (`SSH_AUTH_SOCK`) — talks the OpenSSH agent protocol
//! to ask a running `ssh-agent` / 1Password / gpg-agent / Yubikey-PKCS11
//! to sign on our behalf.
//!
//! Wire-up lands in Phase 3c. For now this module exposes the type
//! signature so feature-gated callers compile, and the implementation
//! returns a clear error.

use super::{Signer, SignerError};

/// Talks the SSH agent protocol over the `SSH_AUTH_SOCK` Unix socket.
#[derive(Debug)]
pub struct AgentSigner {
    pubkey_blob: Vec<u8>,
    fingerprint: String,
    sock_path: String,
}

impl AgentSigner {
    /// Construct an `AgentSigner` for a specific pubkey fingerprint.
    /// (Implementation lands in Phase 3c.)
    pub fn from_env(_fingerprint: Option<&str>) -> Result<Self, SignerError> {
        Err(SignerError::Agent(
            "AgentSigner not implemented yet (Phase 3c)".into(),
        ))
    }

    /// Direct constructor used in tests against a fake agent.
    /// (Wired up in Phase 3c.)
    #[doc(hidden)]
    pub fn __from_parts(pubkey_blob: Vec<u8>, fingerprint: String, sock_path: String) -> Self {
        Self {
            pubkey_blob,
            fingerprint,
            sock_path,
        }
    }
}

impl Signer for AgentSigner {
    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn pubkey_blob(&self) -> &[u8] {
        &self.pubkey_blob
    }

    fn sign(&self, _data: &[u8]) -> Result<Vec<u8>, SignerError> {
        Err(SignerError::Agent(format!(
            "AgentSigner sign over {} not implemented yet (Phase 3c)",
            self.sock_path
        )))
    }
}
