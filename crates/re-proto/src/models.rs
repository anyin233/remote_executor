//! Data-transfer objects shared across server / worker / ctl.
//!
//! Phase 2 introduces the minimum subset needed to drive
//! [`canonical_task_bytes`](crate::task_sig::canonical_task_bytes):
//! [`Task`], [`TaskKind`], [`TaskLimits`], [`TaskState`], [`Artifact`].
//! Phase 4 fleshes the rest out (`LogChunk`, `WorkerInit*`,
//! `WorkerPoll*`, `SignedTask`, `AuthChallenge`, `AuthLogin*`, ...).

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
}
