//! OpenSSH private-key file signer (Ed25519 / RSA-SHA2-512).

use std::path::Path;

use ed25519_dalek::{Signer as Ed25519Signer, SigningKey as Ed25519SigningKey};
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use sha2::Sha512;
use ssh_key::PrivateKey as SshPrivateKey;

use crate::{constants, pubkey::fingerprint_pubkey_blob, wire::ssh_string};

use super::{Signer, SignerError};

#[derive(Debug, Clone)]
enum KeyMaterial {
    Ed25519(Ed25519SigningKey),
    Rsa(RsaPrivateKey),
}

/// Signs locally with a private key loaded from an OpenSSH-format file or
/// constructed in memory.
#[derive(Debug, Clone)]
pub struct KeyFileSigner {
    inner: KeyMaterial,
    pubkey_blob: Vec<u8>,
    fingerprint: String,
}

impl KeyFileSigner {
    /// Load from an OpenSSH-format private-key file.
    pub fn from_openssh_file(
        path: impl AsRef<Path>,
        password: Option<&[u8]>,
    ) -> Result<Self, SignerError> {
        let bytes = std::fs::read(path.as_ref())?;
        let pem = std::str::from_utf8(&bytes)
            .map_err(|e| SignerError::KeyParse(format!("openssh key not utf-8: {e}")))?;
        let mut sk =
            SshPrivateKey::from_openssh(pem).map_err(|e| SignerError::KeyParse(e.to_string()))?;
        if sk.is_encrypted() {
            let pass = password.ok_or_else(|| {
                SignerError::KeyParse("key is encrypted but no password supplied".into())
            })?;
            sk = sk
                .decrypt(pass)
                .map_err(|e| SignerError::KeyParse(format!("decrypt: {e}")))?;
        }
        Self::from_ssh_key(&sk)
    }

    /// Construct from an already-decrypted [`ssh_key::PrivateKey`].
    pub fn from_ssh_key(sk: &SshPrivateKey) -> Result<Self, SignerError> {
        match sk.key_data() {
            ssh_key::private::KeypairData::Ed25519(kp) => {
                let signing = Ed25519SigningKey::from_bytes(&kp.private.to_bytes());
                let pub_blob = ed25519_pub_blob(&signing);
                let fp = fingerprint_pubkey_blob(&pub_blob);
                Ok(Self {
                    inner: KeyMaterial::Ed25519(signing),
                    pubkey_blob: pub_blob,
                    fingerprint: fp,
                })
            }
            ssh_key::private::KeypairData::Rsa(kp) => {
                let priv_key = rsa_priv_from_ssh(kp)?;
                let bits = u32::try_from(priv_key.size())
                    .map_err(|_| SignerError::KeyParse("rsa key too large".into()))?
                    .saturating_mul(8);
                if bits < constants::RSA_MIN_BITS {
                    return Err(SignerError::RsaTooSmall(bits));
                }
                let pub_blob = rsa_pub_blob(&priv_key);
                let fp = fingerprint_pubkey_blob(&pub_blob);
                Ok(Self {
                    inner: KeyMaterial::Rsa(priv_key),
                    pubkey_blob: pub_blob,
                    fingerprint: fp,
                })
            }
            other => Err(SignerError::UnsupportedAlgorithm(format!(
                "{:?}",
                other.algorithm()
            ))),
        }
    }

    /// Convenience constructor for tests / in-memory ed25519 signers.
    pub fn from_ed25519_signing_key(sk: Ed25519SigningKey) -> Self {
        let pub_blob = ed25519_pub_blob(&sk);
        let fp = fingerprint_pubkey_blob(&pub_blob);
        Self {
            inner: KeyMaterial::Ed25519(sk),
            pubkey_blob: pub_blob,
            fingerprint: fp,
        }
    }
}

fn ed25519_pub_blob(sk: &Ed25519SigningKey) -> Vec<u8> {
    let mut blob = ssh_string(b"ssh-ed25519");
    blob.extend(ssh_string(sk.verifying_key().as_bytes()));
    blob
}

#[allow(clippy::many_single_char_names)] // RSA component letters are canonical
fn rsa_priv_from_ssh(kp: &ssh_key::private::RsaKeypair) -> Result<RsaPrivateKey, SignerError> {
    use rsa::BigUint;
    let n = BigUint::from_bytes_be(kp.public.n.as_positive_bytes().unwrap_or(&[]));
    let e = BigUint::from_bytes_be(kp.public.e.as_positive_bytes().unwrap_or(&[]));
    let d = BigUint::from_bytes_be(kp.private.d.as_positive_bytes().unwrap_or(&[]));
    let p = BigUint::from_bytes_be(kp.private.p.as_positive_bytes().unwrap_or(&[]));
    let q = BigUint::from_bytes_be(kp.private.q.as_positive_bytes().unwrap_or(&[]));
    RsaPrivateKey::from_components(n, e, d, vec![p, q])
        .map_err(|e| SignerError::RsaSign(format!("rsa from_components: {e}")))
}

fn rsa_pub_blob(priv_key: &RsaPrivateKey) -> Vec<u8> {
    use rsa::traits::PublicKeyParts;
    let pub_key = priv_key.to_public_key();
    let e = pub_key.e().to_bytes_be();
    let n = pub_key.n().to_bytes_be();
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

impl Signer for KeyFileSigner {
    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn pubkey_blob(&self) -> &[u8] {
        &self.pubkey_blob
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignerError> {
        match &self.inner {
            KeyMaterial::Ed25519(sk) => {
                let raw = sk.sign(data).to_bytes();
                let mut wire = ssh_string(b"ssh-ed25519");
                wire.extend(ssh_string(&raw));
                Ok(wire)
            }
            KeyMaterial::Rsa(sk) => {
                let signing_key = RsaSigningKey::<Sha512>::new(sk.clone());
                let raw = signing_key.sign(data).to_bytes();
                let mut wire = ssh_string(b"rsa-sha2-512");
                wire.extend(ssh_string(&raw));
                Ok(wire)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::verify_ssh_wire_signature;

    #[test]
    fn ed25519_sign_then_verify() {
        let sk = Ed25519SigningKey::from_bytes(&[42u8; 32]);
        let signer = KeyFileSigner::from_ed25519_signing_key(sk);
        let msg = b"canonical bytes";
        let wire_sig = signer.sign(msg).unwrap();
        verify_ssh_wire_signature(signer.pubkey_blob(), &wire_sig, msg)
            .expect("self-verify must succeed");
    }

    #[test]
    fn ed25519_signer_fingerprint_format() {
        let sk = Ed25519SigningKey::from_bytes(&[42u8; 32]);
        let signer = KeyFileSigner::from_ed25519_signing_key(sk);
        assert!(signer.fingerprint().starts_with("SHA256:"));
        assert_eq!(signer.fingerprint().len(), "SHA256:".len() + 43);
    }
}
