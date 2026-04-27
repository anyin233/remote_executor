"""Protocol-level constants shared across server / worker / ctl."""

from __future__ import annotations

# ---- Signature headers (ctl -> server) ------------------------------------
HDR_TIMESTAMP = "X-RE-Timestamp"
HDR_NONCE = "X-RE-Nonce"
HDR_KEY_FP = "X-RE-Key-Fingerprint"
HDR_SIG = "X-RE-Signature"

# Canonical request envelope marker (first line of canonical string)
CANONICAL_VERSION = "RE-V1"

# SSH signature namespace (SSHSIG) used for both login challenge and per-request
SIG_NAMESPACE = "remote-executor@v1"

# ---- Timing windows --------------------------------------------------------
TIMESTAMP_SKEW_SEC = 60
NONCE_TTL_SEC = 5 * 60
CHALLENGE_TTL_SEC = 60
SESSION_TTL_HOURS_DEFAULT = 12
WORKER_REGISTER_CODE_TTL_SEC = 600
WORKER_OFFLINE_AFTER_SEC = 30
WORKER_LOST_AFTER_SEC = 5 * 60

# ---- Worker payload markers -----------------------------------------------
PWD_MARKER_PREFIX = "__RE_PWD__:"

# ---- Limits (defaults) -----------------------------------------------------
DEFAULT_MAX_TOTAL_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB
DEFAULT_MAX_FILES = 1000

# ---- Storage ---------------------------------------------------------------
DEFAULT_TTL_DAYS = 7
DEFAULT_SOFT_QUOTA_BYTES = 50 * 1024 * 1024 * 1024  # 50 GiB
DEFAULT_HARD_MIN_FREE_PCT = 5

# ---- Allowed SSH key algorithms -------------------------------------------
ALLOWED_KEY_ALGS = ("ssh-ed25519", "rsa-sha2-512")
RSA_MIN_BITS = 3072
