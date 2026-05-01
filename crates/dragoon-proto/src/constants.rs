//! Protocol-level constants shared across server / worker / ctl.
//!
//! Mirrors `python/src/remote_executor/shared/constants.py` 1:1. Every
//! number and string is part of the wire contract.

// ---- Signature headers (ctl -> server) ------------------------------------
pub const HDR_TIMESTAMP: &str = "X-RE-Timestamp";
pub const HDR_NONCE: &str = "X-RE-Nonce";
pub const HDR_KEY_FP: &str = "X-RE-Key-Fingerprint";
pub const HDR_SIG: &str = "X-RE-Signature";

/// Canonical request envelope marker (first line of canonical string).
pub const CANONICAL_VERSION: &str = "RE-V1";

/// Canonical task envelope marker (first line of `TASK-V1` task signature input).
pub const CANONICAL_TASK_VERSION: &str = "TASK-V1";

/// SSH signature namespace (SSHSIG) used for both login challenge and per-request.
pub const SIG_NAMESPACE: &str = "remote-executor@v1";

// ---- Timing windows --------------------------------------------------------
pub const TIMESTAMP_SKEW_SEC: i64 = 60;
pub const NONCE_TTL_SEC: i64 = 5 * 60;
pub const CHALLENGE_TTL_SEC: i64 = 60;
pub const SESSION_TTL_HOURS_DEFAULT: i64 = 12;
pub const WORKER_REGISTER_CODE_TTL_SEC: i64 = 600;
pub const ORPHAN_SWEEP_INTERVAL_SEC_DEFAULT: i64 = 300;
pub const WORKER_OFFLINE_AFTER_SEC: i64 = 30;
pub const WORKER_LOST_AFTER_SEC: i64 = 5 * 60;

// ---- Worker payload markers -----------------------------------------------
pub const PWD_MARKER_PREFIX: &str = "__RE_PWD__:";

// ---- Limits (defaults) -----------------------------------------------------
pub const DEFAULT_MAX_TOTAL_SIZE_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB
pub const DEFAULT_MAX_FILES: u64 = 1000;

// ---- Storage ---------------------------------------------------------------
pub const DEFAULT_TTL_DAYS: u64 = 7;
pub const DEFAULT_SOFT_QUOTA_BYTES: u64 = 50 * 1024 * 1024 * 1024; // 50 GiB
pub const DEFAULT_HARD_MIN_FREE_PCT: u32 = 5;

// ---- Allowed SSH key algorithms -------------------------------------------
pub const ALLOWED_KEY_ALGS: &[&str] = &["ssh-ed25519", "rsa-sha2-512"];
pub const RSA_MIN_BITS: u32 = 3072;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_names_match_design() {
        assert_eq!(HDR_TIMESTAMP, "X-RE-Timestamp");
        assert_eq!(HDR_NONCE, "X-RE-Nonce");
        assert_eq!(HDR_KEY_FP, "X-RE-Key-Fingerprint");
        assert_eq!(HDR_SIG, "X-RE-Signature");
    }

    #[test]
    fn canonical_version_is_re_v1() {
        assert_eq!(CANONICAL_VERSION, "RE-V1");
    }

    #[test]
    fn limits_match_python_defaults() {
        assert_eq!(DEFAULT_MAX_TOTAL_SIZE_BYTES, 104_857_600);
        assert_eq!(DEFAULT_MAX_FILES, 1000);
        assert_eq!(DEFAULT_SOFT_QUOTA_BYTES, 53_687_091_200);
        assert_eq!(DEFAULT_TTL_DAYS, 7);
    }

    #[test]
    fn allowed_key_algs_are_ed25519_and_rsa_sha2_512() {
        assert_eq!(ALLOWED_KEY_ALGS, &["ssh-ed25519", "rsa-sha2-512"]);
        assert_eq!(RSA_MIN_BITS, 3072);
    }
}
