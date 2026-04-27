//! Minimal `ssh-agent` protocol client over `SSH_AUTH_SOCK`.
//!
//! Mirrors `python/.../ctl/signer.py`: implements just enough of
//! [draft-miller-ssh-agent] to enumerate identities and request a
//! single signature. Signs synchronously over `std::os::unix::net::UnixStream`
//! — short-lived connection per `sign()` call, matching the Python flow.
//!
//! Crucially, ssh-rsa pubkeys are signed with `flags=4`
//! (`SSH_AGENT_RSA_SHA2_512`) so we get an `rsa-sha2-512` wire signature
//! back rather than the default SHA-1 `ssh-rsa` (which the verifier
//! rejects on principle).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use crate::pubkey::fingerprint_pubkey_blob;
use crate::wire::{read_ssh_string, ssh_string};

use super::{Signer, SignerError};

const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

/// SSH-agent-backed signer. Holds the chosen pubkey blob + the socket path
/// and re-opens a fresh `UnixStream` for every `sign()` call.
#[derive(Debug, Clone)]
pub struct AgentSigner {
    pubkey_blob: Vec<u8>,
    fingerprint: String,
    sock_path: String,
}

impl AgentSigner {
    /// Connect to `$SSH_AUTH_SOCK` (or the explicit `sock_path` override),
    /// list identities, and bind to one. If `fingerprint` is `Some`, the
    /// matching key must be present; otherwise the first identity wins.
    pub fn from_env(
        fingerprint: Option<&str>,
        sock_path: Option<&str>,
    ) -> Result<Self, SignerError> {
        let path = match sock_path {
            Some(s) => s.to_owned(),
            None => std::env::var("SSH_AUTH_SOCK")
                .map_err(|_| SignerError::Agent("SSH_AUTH_SOCK is not set".into()))?,
        };
        let keys = list_agent_keys(&path)?;
        if keys.is_empty() {
            return Err(SignerError::Agent("ssh-agent has no keys loaded".into()));
        }
        let blob = match fingerprint {
            None => keys.into_iter().next().expect("checked is_empty above"),
            Some(want) => keys
                .into_iter()
                .find(|b| fingerprint_pubkey_blob(b) == want)
                .ok_or_else(|| {
                    SignerError::Agent(format!("ssh-agent has no key with fingerprint {want}"))
                })?,
        };
        Ok(Self {
            fingerprint: fingerprint_pubkey_blob(&blob),
            pubkey_blob: blob,
            sock_path: path,
        })
    }
}

/// Enumerate the public keys the agent is willing to sign with.
pub fn list_agent_keys(sock_path: &str) -> Result<Vec<Vec<u8>>, SignerError> {
    let resp = round_trip(sock_path, &[SSH_AGENTC_REQUEST_IDENTITIES])?;
    if resp.first() != Some(&SSH_AGENT_IDENTITIES_ANSWER) {
        return Err(SignerError::Agent(format!(
            "agent rejected REQUEST_IDENTITIES: type {:?}",
            resp.first()
        )));
    }
    let body = &resp[1..];
    if body.len() < 4 {
        return Err(SignerError::Agent("identities answer truncated".into()));
    }
    let count = u32::from_be_bytes(body[..4].try_into().expect("len checked")) as usize;
    let mut cursor = &body[4..];
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let (blob, after_blob) =
            read_ssh_string(cursor).map_err(|e| SignerError::Agent(e.to_string()))?;
        let (_comment, after_comment) =
            read_ssh_string(after_blob).map_err(|e| SignerError::Agent(e.to_string()))?;
        out.push(blob.to_vec());
        cursor = after_comment;
    }
    Ok(out)
}

fn round_trip(sock_path: &str, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
    let mut s = UnixStream::connect(sock_path)?;
    let len = u32::try_from(msg.len())
        .map_err(|_| SignerError::Agent("agent message larger than u32::MAX".into()))?;
    s.write_all(&len.to_be_bytes())?;
    s.write_all(msg)?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr)?;
    let n = u32::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

impl Signer for AgentSigner {
    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn pubkey_blob(&self) -> &[u8] {
        &self.pubkey_blob
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignerError> {
        // Determine flags: ssh-rsa keys must request rsa-sha2-512 signatures
        // explicitly via flag 4, or the agent returns a SHA-1 signature
        // which the verifier always rejects.
        let (alg, _) = read_ssh_string(&self.pubkey_blob)
            .map_err(|e| SignerError::Agent(e.to_string()))?;
        let flags: u32 = if alg == b"ssh-rsa" {
            SSH_AGENT_RSA_SHA2_512
        } else {
            0
        };

        let mut msg = Vec::with_capacity(1 + 4 + self.pubkey_blob.len() + 4 + data.len() + 4);
        msg.push(SSH_AGENTC_SIGN_REQUEST);
        msg.extend(ssh_string(&self.pubkey_blob));
        msg.extend(ssh_string(data));
        msg.extend(flags.to_be_bytes());

        let resp = round_trip(&self.sock_path, &msg)?;
        if resp.first() != Some(&SSH_AGENT_SIGN_RESPONSE) {
            return Err(SignerError::Agent(format!(
                "agent refused to sign: type {:?}",
                resp.first()
            )));
        }
        let (sig_wire, _) = read_ssh_string(&resp[1..])
            .map_err(|e| SignerError::Agent(e.to_string()))?;
        Ok(sig_wire.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::verify_ssh_wire_signature;
    use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    /// In-memory fake ssh-agent that serves one connection then exits.
    /// Modelled after `_FakeAgent` in `python/tests/unit/test_ctl_signer.py`.
    struct FakeAgent {
        sock_path: PathBuf,
        pub_blob: Vec<u8>,
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl FakeAgent {
        fn start(sock_path: PathBuf, signing_key: SigningKey) -> Self {
            let mut blob = ssh_string(b"ssh-ed25519");
            blob.extend(ssh_string(signing_key.verifying_key().as_bytes()));
            let stop = Arc::new(AtomicBool::new(false));
            let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
            listener
                .set_nonblocking(true)
                .expect("set_nonblocking");
            let stop_for_thread = Arc::clone(&stop);
            let pub_blob_clone = blob.clone();
            let handle = thread::spawn(move || {
                while !stop_for_thread.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut conn, _)) => {
                            let _ = handle_conn(&mut conn, &pub_blob_clone, &signing_key);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => return,
                    }
                }
            });
            Self {
                sock_path,
                pub_blob: blob,
                stop,
                thread: Some(handle),
            }
        }
    }

    impl Drop for FakeAgent {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(h) = self.thread.take() {
                let _ = h.join();
            }
            let _ = std::fs::remove_file(&self.sock_path);
        }
    }

    fn handle_conn(
        conn: &mut std::os::unix::net::UnixStream,
        pub_blob: &[u8],
        priv_key: &SigningKey,
    ) -> std::io::Result<()> {
        loop {
            let mut hdr = [0u8; 4];
            if conn.read_exact(&mut hdr).is_err() {
                return Ok(());
            }
            let n = u32::from_be_bytes(hdr) as usize;
            let mut body = vec![0u8; n];
            conn.read_exact(&mut body)?;
            let t = body[0];
            let payload = &body[1..];
            match t {
                SSH_AGENTC_REQUEST_IDENTITIES => {
                    let mut resp = vec![SSH_AGENT_IDENTITIES_ANSWER];
                    resp.extend((1u32).to_be_bytes());
                    resp.extend(ssh_string(pub_blob));
                    resp.extend(ssh_string(b"comment"));
                    let len = u32::try_from(resp.len()).unwrap();
                    conn.write_all(&len.to_be_bytes())?;
                    conn.write_all(&resp)?;
                }
                SSH_AGENTC_SIGN_REQUEST => {
                    // payload: string blob || string data || u32 flags
                    let (_blob, after_blob) = read_ssh_string(payload).expect("blob");
                    let (data, _trailing) = read_ssh_string(after_blob).expect("data");
                    let raw_sig = priv_key.sign(data).to_bytes();
                    let mut wire = ssh_string(b"ssh-ed25519");
                    wire.extend(ssh_string(&raw_sig));
                    let mut answer = vec![SSH_AGENT_SIGN_RESPONSE];
                    answer.extend(ssh_string(&wire));
                    let len = u32::try_from(answer.len()).unwrap();
                    conn.write_all(&len.to_be_bytes())?;
                    conn.write_all(&answer)?;
                }
                _ => {
                    let resp = vec![5u8]; // SSH_AGENT_FAILURE
                    let len = u32::try_from(resp.len()).unwrap();
                    conn.write_all(&len.to_be_bytes())?;
                    conn.write_all(&resp)?;
                    return Ok(());
                }
            }
        }
    }

    fn unique_sock_path() -> PathBuf {
        let dir = tempfile::tempdir().expect("tempdir");
        // tempdir is dropped at end of test; for a unix socket we just need
        // a path that exists in a directory we own. Leak the dir handle so
        // the path remains valid for the test duration.
        let p = dir.path().join("agent.sock");
        Box::leak(Box::new(dir));
        p
    }

    #[test]
    fn list_keys_against_fake_agent() {
        let sock = unique_sock_path();
        let agent = FakeAgent::start(sock.clone(), SigningKey::from_bytes(&[3u8; 32]));
        // give the listener a moment to be ready
        thread::sleep(Duration::from_millis(50));
        let blobs = list_agent_keys(sock.to_str().unwrap()).expect("list");
        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0], agent.pub_blob);
    }

    #[test]
    fn agent_signer_signs_and_self_verifies() {
        let sock = unique_sock_path();
        let agent = FakeAgent::start(sock.clone(), SigningKey::from_bytes(&[5u8; 32]));
        thread::sleep(Duration::from_millis(50));
        let signer = AgentSigner::from_env(None, Some(sock.to_str().unwrap()))
            .expect("from_env");
        let msg = b"canonical bytes from ctl";
        let sig = signer.sign(msg).expect("sign");
        verify_ssh_wire_signature(&agent.pub_blob, &sig, msg)
            .expect("agent-produced signature must verify");
    }

    #[test]
    fn agent_signer_picks_by_fingerprint() {
        let sock = unique_sock_path();
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let _agent = FakeAgent::start(sock.clone(), key.clone());
        thread::sleep(Duration::from_millis(50));
        let mut want_blob = ssh_string(b"ssh-ed25519");
        want_blob.extend(ssh_string(key.verifying_key().as_bytes()));
        let want_fp = fingerprint_pubkey_blob(&want_blob);

        let s = AgentSigner::from_env(Some(&want_fp), Some(sock.to_str().unwrap()))
            .expect("from_env with fp");
        assert_eq!(s.fingerprint(), want_fp);

        // a wrong fingerprint must error
        let bogus_fp = "SHA256:bogusbogusbogusbogusbogusbogusbogusbogusbogus";
        let err =
            AgentSigner::from_env(Some(bogus_fp), Some(sock.to_str().unwrap())).unwrap_err();
        assert!(matches!(err, SignerError::Agent(_)));
    }
}
