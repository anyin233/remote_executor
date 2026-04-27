//! Server → worker task signing: canonical bytes (Phase 2) + sign / verify
//! (Phase 3).
//!
//! The wire contract is:
//!
//! ```text
//! TASK-V1\n
//! <JSON with sorted keys at every nesting level, no whitespace, raw UTF-8>
//! ```
//!
//! Mirrors `python/.../shared/task_signing.py`. Only the *immutable* task
//! fields enter the canonical bytes — mutable server state (state,
//! timestamps, `exit_code`, error, artifacts) is intentionally excluded so a
//! task can advance through its state machine without invalidating the
//! signature the worker pinned at delivery time.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use thiserror::Error;

use crate::{
    constants,
    models::Task,
    pubkey::fingerprint_pubkey_blob,
    verify::{verify_ssh_wire_signature, SignatureVerifyError},
    wire::ssh_string,
};

/// Build the canonical TASK-V1 byte string for `task`.
///
/// Implementation notes: we never serialize a Rust struct directly. Python
/// uses `json.dumps(payload, sort_keys=True, separators=(",",":"))` which
/// sorts keys *recursively* at every nesting level; matching that requires
/// hand-building the document as a `BTreeMap<&'static str, Value>` (a
/// `BTreeMap` iterates lexicographically, and `serde_json`'s compact
/// formatter writes `,` and `:` without spaces). Default `serde_json`
/// escaping already matches Python's `ensure_ascii=False` (raw UTF-8 for
/// non-ASCII, JSON-escape for control bytes and `"` / `\`).
pub fn canonical_task_bytes(task: &Task) -> Vec<u8> {
    let mut limits = BTreeMap::<&'static str, Value>::new();
    limits.insert("max_files", Value::from(task.limits.max_files));
    limits.insert(
        "max_total_size_bytes",
        Value::from(task.limits.max_total_size_bytes),
    );
    limits.insert(
        "timeout_sec",
        task.limits.timeout_sec.map_or(Value::Null, Value::from),
    );

    let collect_arr: Vec<Value> = task
        .collect
        .iter()
        .cloned()
        .map(Value::String)
        .collect();

    let mut root = BTreeMap::<&'static str, Value>::new();
    root.insert("collect", Value::Array(collect_arr));
    root.insert(
        "fetch_path",
        task.fetch_path
            .as_ref()
            .map_or(Value::Null, |s| Value::String(s.clone())),
    );
    root.insert("kind", Value::String(task.kind.as_wire_str().to_owned()));
    root.insert(
        "limits",
        serde_json::to_value(&limits).expect("BTreeMap<&str, Value> is always serializable"),
    );
    root.insert("payload", Value::String(task.payload.clone()));
    root.insert("task_id", Value::String(task.task_id.clone()));
    root.insert("worker_name", Value::String(task.worker_name.clone()));
    root.insert("worker_seq", Value::from(task.worker_seq));

    let body = serde_json::to_vec(&root)
        .expect("BTreeMap<&str, Value> compact serialization is infallible");

    let mut out = Vec::with_capacity(constants::CANONICAL_TASK_VERSION.len() + 1 + body.len());
    out.extend_from_slice(constants::CANONICAL_TASK_VERSION.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&body);
    out
}

#[derive(Debug, Error)]
pub enum TaskSignatureError {
    #[error("signature is not valid base64: {0}")]
    BadBase64(String),
    #[error("task signature did not verify: {0}")]
    Verify(#[from] SignatureVerifyError),
}

/// Compute the SSH-wire ed25519 public-key blob for a [`SigningKey`].
pub fn ed25519_public_blob(sk: &SigningKey) -> Vec<u8> {
    let mut blob = ssh_string(b"ssh-ed25519");
    blob.extend(ssh_string(sk.verifying_key().as_bytes()));
    blob
}

/// Sign `task`'s canonical bytes with the server's task-signing private
/// key. Returns `(signature_b64, server_key_fingerprint)`.
///
/// Mirrors `task_signing.sign_task` in the Python tree.
pub fn sign_task(priv_key: &SigningKey, task: &Task) -> (String, String) {
    let canonical = canonical_task_bytes(task);
    let raw = priv_key.sign(&canonical).to_bytes();
    let mut wire = ssh_string(b"ssh-ed25519");
    wire.extend(ssh_string(&raw));
    let sig_b64 = STANDARD.encode(&wire);
    let fp = fingerprint_pubkey_blob(&ed25519_public_blob(priv_key));
    (sig_b64, fp)
}

/// Verify `signature_b64` against `task`'s canonical bytes using
/// `server_pubkey_blob`. Returns `Ok(())` only when the signature is
/// valid; every other path produces a [`TaskSignatureError`] variant.
pub fn verify_task(
    task: &Task,
    signature_b64: &str,
    server_pubkey_blob: &[u8],
) -> Result<(), TaskSignatureError> {
    let wire = STANDARD
        .decode(signature_b64)
        .map_err(|e| TaskSignatureError::BadBase64(e.to_string()))?;
    let canonical = canonical_task_bytes(task);
    verify_ssh_wire_signature(server_pubkey_blob, &wire, &canonical).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{TaskKind, TaskLimits, TaskState};
    use chrono::TimeZone;

    fn fixed_task(payload: &str) -> Task {
        Task {
            task_id: "tsk_xyz".into(),
            worker_name: "lab-w1".into(),
            submitter: "alice".into(),
            kind: TaskKind::Command,
            payload: payload.into(),
            collect: vec!["outputs/*.log".into()],
            limits: TaskLimits {
                max_total_size_bytes: 1024,
                max_files: 10,
                timeout_sec: None,
            },
            state: TaskState::Queued,
            submitted_at: chrono::Utc.with_ymd_and_hms(2026, 4, 27, 0, 0, 0).unwrap(),
            started_at: None,
            finished_at: None,
            exit_code: None,
            final_pwd: None,
            artifacts: vec![],
            error: None,
            fetch_path: None,
            worker_seq: 1,
        }
    }

    #[test]
    fn starts_with_task_v1_header() {
        let bytes = canonical_task_bytes(&fixed_task("echo hi"));
        assert!(bytes.starts_with(b"TASK-V1\n"));
    }

    #[test]
    fn keys_appear_in_lexicographic_order() {
        let bytes = canonical_task_bytes(&fixed_task("echo"));
        let s = std::str::from_utf8(&bytes).unwrap();
        // root-level keys: collect, fetch_path, kind, limits, payload, task_id,
        // worker_name, worker_seq
        let pos = |needle: &str| s.find(needle).unwrap();
        assert!(pos("\"collect\"") < pos("\"fetch_path\""));
        assert!(pos("\"fetch_path\"") < pos("\"kind\""));
        assert!(pos("\"kind\"") < pos("\"limits\""));
        assert!(pos("\"limits\"") < pos("\"payload\""));
        assert!(pos("\"payload\"") < pos("\"task_id\""));
        assert!(pos("\"task_id\"") < pos("\"worker_name\""));
        assert!(pos("\"worker_name\"") < pos("\"worker_seq\""));
    }

    #[test]
    fn limits_keys_also_lexicographic() {
        let bytes = canonical_task_bytes(&fixed_task("echo"));
        let s = std::str::from_utf8(&bytes).unwrap();
        let pos = |needle: &str| s.find(needle).unwrap();
        assert!(pos("\"max_files\"") < pos("\"max_total_size_bytes\""));
        assert!(pos("\"max_total_size_bytes\"") < pos("\"timeout_sec\""));
    }

    #[test]
    fn no_whitespace_in_compact_json() {
        let bytes = canonical_task_bytes(&fixed_task("echo"));
        let s = std::str::from_utf8(&bytes).unwrap();
        // The JSON body (everything after the TASK-V1\n prefix) must not
        // contain any space characters.
        let body = &s["TASK-V1\n".len()..];
        assert!(!body.contains(' '), "compact JSON should not contain spaces");
    }

    #[test]
    fn changes_with_payload() {
        let a = canonical_task_bytes(&fixed_task("echo a"));
        let b = canonical_task_bytes(&fixed_task("echo b"));
        assert_ne!(a, b);
    }

    #[test]
    fn changes_with_worker_seq() {
        let mut t = fixed_task("echo");
        let a = canonical_task_bytes(&t);
        t.worker_seq = 99;
        let b = canonical_task_bytes(&t);
        assert_ne!(a, b);
    }

    #[test]
    fn unicode_payload_is_raw_utf8_not_unicode_escaped() {
        let mut t = fixed_task("echo héllo 世界");
        t.payload = "héllo 世界".into();
        let bytes = canonical_task_bytes(&t);
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.contains("héllo"), "non-ASCII must NOT be \\u-escaped");
        assert!(s.contains("世界"));
    }

    #[test]
    fn excludes_mutable_fields() {
        let mut t = fixed_task("echo");
        let a = canonical_task_bytes(&t);
        // Changing state, timestamps, exit_code, error, artifacts must
        // NOT change the canonical bytes.
        t.state = TaskState::Running;
        t.exit_code = Some(0);
        t.final_pwd = Some("/tmp".into());
        t.error = Some("nope".into());
        t.started_at = Some(chrono::Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap());
        let b = canonical_task_bytes(&t);
        assert_eq!(a, b);
    }

    fn signing_key_for_test() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn sign_then_verify_round_trip() {
        let sk = signing_key_for_test();
        let pub_blob = ed25519_public_blob(&sk);
        let task = fixed_task("echo round-trip");
        let (sig_b64, fp) = sign_task(&sk, &task);
        assert!(fp.starts_with("SHA256:"));
        verify_task(&task, &sig_b64, &pub_blob).expect("happy path");
    }

    #[test]
    fn verify_rejects_tampered_payload() {
        let sk = signing_key_for_test();
        let pub_blob = ed25519_public_blob(&sk);
        let task = fixed_task("echo good");
        let (sig_b64, _) = sign_task(&sk, &task);
        let mut tampered = task.clone();
        tampered.payload = "rm -rf /".into();
        let err = verify_task(&tampered, &sig_b64, &pub_blob).unwrap_err();
        assert!(matches!(err, TaskSignatureError::Verify(_)));
    }

    #[test]
    fn verify_rejects_wrong_pubkey() {
        let sk = signing_key_for_test();
        let task = fixed_task("echo");
        let (sig_b64, _) = sign_task(&sk, &task);
        let other = SigningKey::from_bytes(&[8u8; 32]);
        let other_pub = ed25519_public_blob(&other);
        let err = verify_task(&task, &sig_b64, &other_pub).unwrap_err();
        assert!(matches!(err, TaskSignatureError::Verify(_)));
    }

    #[test]
    fn verify_rejects_garbage_base64() {
        let sk = signing_key_for_test();
        let pub_blob = ed25519_public_blob(&sk);
        let task = fixed_task("echo");
        let err = verify_task(&task, "not-base64!!!", &pub_blob).unwrap_err();
        assert!(matches!(err, TaskSignatureError::BadBase64(_)));
    }
}
