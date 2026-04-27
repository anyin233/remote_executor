//! Data-transfer objects shared across server / worker / ctl.
//!
//! Mirrors `python/src/remote_executor/shared/models.py` 1:1. Every
//! struct here is part of the wire contract; field names and serde
//! attributes track the Python pydantic models exactly.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::constants;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Command,
    Script,
    Fetch,
}

impl TaskKind {
    /// Wire-format string used in canonical task bytes and JSON output.
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::Script => "script",
            Self::Fetch => "fetch",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TaskState {
    Queued,
    Running,
    Completed,
    Failed,
    Timeout,
    Cancelling,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskLimits {
    pub max_total_size_bytes: u64,
    pub max_files: u64,
    #[serde(default)]
    pub timeout_sec: Option<u64>,
}

impl Default for TaskLimits {
    fn default() -> Self {
        Self {
            max_total_size_bytes: constants::DEFAULT_MAX_TOTAL_SIZE_BYTES,
            max_files: constants::DEFAULT_MAX_FILES,
            timeout_sec: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub path: String,
    pub size: u64,
    /// 64-char lowercase hex SHA-256.
    pub sha256: String,
}

/// Server-authoritative task record. Mutable fields (state, timestamps,
/// `exit_code`, ...) are part of the payload but **deliberately excluded**
/// from the canonical bytes used for the server→worker signature — see
/// [`crate::task_sig::canonical_task_bytes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub task_id: String,
    pub worker_name: String,
    pub submitter: String,
    pub kind: TaskKind,
    pub payload: String,
    #[serde(default)]
    pub collect: Vec<String>,
    #[serde(default)]
    pub limits: TaskLimits,
    pub state: TaskState,
    pub submitted_at: DateTime<Utc>,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub final_pwd: Option<String>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub fetch_path: Option<String>,
    #[serde(default)]
    pub worker_seq: i64,
}

// --------------------------------------------------------------------------
// Worker protocol
// --------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum WorkerStatus {
    Idle,
    Busy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerInitRequest {
    pub register_code: String,
    pub name: String,
    /// Worker-generated SSH-wire pubkey (base64). Reserved for future
    /// worker→server reverse-direction signing.
    #[serde(default)]
    pub client_pubkey_b64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerInitResponse {
    pub worker_token: String,
    pub worker_id: i64,
    pub server_pubkey_b64: String,
    pub server_key_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerPollRequest {
    pub status: WorkerStatus,
    #[serde(default)]
    pub current_task_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTask {
    pub task: Task,
    pub signature_b64: String,
    pub server_key_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerPollResponse {
    #[serde(default)]
    pub task: Option<SignedTask>,
    #[serde(default)]
    pub cancel_task_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogChunk {
    pub task_id: String,
    pub seq: u64,
    pub stream: LogStream,
    pub data_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerFinish {
    pub task_id: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub final_pwd: Option<String>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub error: Option<String>,
}

// --------------------------------------------------------------------------
// ctl-side task submission
// --------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSubmit {
    pub worker_name: String,
    pub kind: TaskKind,
    pub payload: String,
    #[serde(default)]
    pub collect: Vec<String>,
    #[serde(default)]
    pub limits: TaskLimits,
    #[serde(default)]
    pub fetch_path: Option<String>,
}

// --------------------------------------------------------------------------
// Auth & per-request signing envelope
// --------------------------------------------------------------------------

/// The four `X-RE-*` signature headers attached to every business
/// ctl→server request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureHeaders {
    pub timestamp: i64,
    pub nonce: String,
    pub key_fingerprint: String,
    pub signature: String,
}

impl SignatureHeaders {
    /// Render to `(name, value)` pairs ready for a [`reqwest`]/`hyper` request.
    pub fn to_headers(&self) -> [(&'static str, String); 4] {
        [
            (constants::HDR_TIMESTAMP, self.timestamp.to_string()),
            (constants::HDR_NONCE, self.nonce.clone()),
            (constants::HDR_KEY_FP, self.key_fingerprint.clone()),
            (constants::HDR_SIG, self.signature.clone()),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthChallenge {
    pub challenge: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthLoginRequest {
    pub username: String,
    pub password: String,
    pub totp_code: String,
    pub challenge: String,
    pub challenge_signature_b64: String,
    pub key_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthLoginResponse {
    pub session_token: String,
    pub expires_at: DateTime<Utc>,
}

// --------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_kind_wire_strings() {
        assert_eq!(TaskKind::Command.as_wire_str(), "command");
        assert_eq!(TaskKind::Script.as_wire_str(), "script");
        assert_eq!(TaskKind::Fetch.as_wire_str(), "fetch");
    }

    #[test]
    fn task_kind_serde_round_trip() {
        for k in [TaskKind::Command, TaskKind::Script, TaskKind::Fetch] {
            let s = serde_json::to_string(&k).unwrap();
            let parsed: TaskKind = serde_json::from_str(&s).unwrap();
            assert_eq!(parsed, k);
            assert_eq!(s.trim_matches('"'), k.as_wire_str());
        }
    }

    #[test]
    fn task_state_serde_uppercase() {
        let s = serde_json::to_string(&TaskState::Cancelling).unwrap();
        assert_eq!(s, "\"CANCELLING\"");
        let parsed: TaskState = serde_json::from_str("\"QUEUED\"").unwrap();
        assert_eq!(parsed, TaskState::Queued);
    }

    #[test]
    fn task_limits_defaults_match_constants() {
        let l = TaskLimits::default();
        assert_eq!(l.max_total_size_bytes, constants::DEFAULT_MAX_TOTAL_SIZE_BYTES);
        assert_eq!(l.max_files, constants::DEFAULT_MAX_FILES);
        assert_eq!(l.timeout_sec, None);
    }

    #[test]
    fn worker_status_serde_uppercase() {
        assert_eq!(serde_json::to_string(&WorkerStatus::Idle).unwrap(), "\"IDLE\"");
        let back: WorkerStatus = serde_json::from_str("\"BUSY\"").unwrap();
        assert_eq!(back, WorkerStatus::Busy);
    }

    #[test]
    fn log_stream_serde_lowercase() {
        assert_eq!(serde_json::to_string(&LogStream::Stdout).unwrap(), "\"stdout\"");
        let back: LogStream = serde_json::from_str("\"stderr\"").unwrap();
        assert_eq!(back, LogStream::Stderr);
    }

    #[test]
    fn signature_headers_render_known_names() {
        let h = SignatureHeaders {
            timestamp: 1_700_000_000,
            nonce: "abc".into(),
            key_fingerprint: "SHA256:fp".into(),
            signature: "sigb64".into(),
        };
        let kv: std::collections::HashMap<_, _> = h.to_headers().into_iter().collect();
        assert_eq!(kv.get(constants::HDR_TIMESTAMP).unwrap(), "1700000000");
        assert_eq!(kv.get(constants::HDR_NONCE).unwrap(), "abc");
        assert_eq!(kv.get(constants::HDR_KEY_FP).unwrap(), "SHA256:fp");
        assert_eq!(kv.get(constants::HDR_SIG).unwrap(), "sigb64");
    }

    #[test]
    fn worker_init_request_minimal_no_pubkey() {
        let json = r#"{"register_code":"x","name":"w1"}"#;
        let req: WorkerInitRequest = serde_json::from_str(json).unwrap();
        assert!(req.client_pubkey_b64.is_none());
    }

    #[test]
    fn signed_task_round_trip() {
        let task = Task {
            task_id: "t".into(),
            worker_name: "w".into(),
            submitter: "u".into(),
            kind: TaskKind::Command,
            payload: "echo".into(),
            collect: vec![],
            limits: TaskLimits::default(),
            state: TaskState::Queued,
            submitted_at: chrono::Utc::now(),
            started_at: None,
            finished_at: None,
            exit_code: None,
            final_pwd: None,
            artifacts: vec![],
            error: None,
            fetch_path: None,
            worker_seq: 1,
        };
        let signed = SignedTask {
            task,
            signature_b64: "abc".into(),
            server_key_fingerprint: "SHA256:fp".into(),
        };
        let s = serde_json::to_string(&signed).unwrap();
        let back: SignedTask = serde_json::from_str(&s).unwrap();
        assert_eq!(back, signed);
    }

    #[test]
    fn worker_finish_optional_fields_default_to_none() {
        let json = r#"{"task_id":"t"}"#;
        let f: WorkerFinish = serde_json::from_str(json).unwrap();
        assert_eq!(f.exit_code, None);
        assert_eq!(f.final_pwd, None);
        assert!(f.artifacts.is_empty());
        assert_eq!(f.error, None);
    }

    #[test]
    fn auth_login_request_round_trip() {
        let req = AuthLoginRequest {
            username: "alice".into(),
            password: "pw".into(),
            totp_code: "123456".into(),
            challenge: "ch".into(),
            challenge_signature_b64: "sig".into(),
            key_fingerprint: "SHA256:fp".into(),
        };
        let s = serde_json::to_string(&req).unwrap();
        let back: AuthLoginRequest = serde_json::from_str(&s).unwrap();
        assert_eq!(back, req);
    }
}
