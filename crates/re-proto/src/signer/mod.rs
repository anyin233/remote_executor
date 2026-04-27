//! ctl-side request signers.
//!
//! Two production paths:
//!
//! - [`keyfile::KeyFileSigner`] (feature `signer-keyfile`): loads an
//!   OpenSSH-format private key file (passwordless or with passphrase).
//! - [`agent::AgentSigner`] (feature `signer-agent`): talks the SSH agent
//!   protocol over `SSH_AUTH_SOCK`. Wired up in Phase 3c.
//!
//! Both implement [`Signer`] and produce SSH-wire signature blobs (`string(alg)
//! || string(raw_sig)`) byte-compatible with what the server's
//! `verify_ssh_wire_signature` accepts.

use thiserror::Error;

#[cfg(feature = "signer-keyfile")]
pub mod keyfile;

#[cfg(feature = "signer-agent")]
pub mod agent;

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("signer io: {0}")]
    Io(#[from] std::io::Error),
    #[error("rsa key too small: {0} < required minimum")]
    RsaTooSmall(u32),
    #[error("unsupported key algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("rsa signing failed: {0}")]
    RsaSign(String),
    #[error("openssh private key: {0}")]
    KeyParse(String),
    #[error("ssh-agent: {0}")]
    Agent(String),
}

/// A request signer. Holds (or has access to) a private key and produces
/// SSH-wire-format signatures over arbitrary bytes.
pub trait Signer {
    /// `SHA256:<base64-no-pad>` fingerprint of the public key.
    fn fingerprint(&self) -> &str;
    /// SSH wire-format public-key blob.
    fn pubkey_blob(&self) -> &[u8];
    /// Sign `data`. Returns SSH wire format `string(alg) || string(raw_sig)`.
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignerError>;
}
