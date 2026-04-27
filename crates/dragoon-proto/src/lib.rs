//! Wire-protocol primitives shared by `dragoon-server`, `dragoon-worker` and `dragoon-ctl`.
//!
//! Anything that crosses the network boundary lives here so the three
//! binaries agree byte-for-byte on canonical strings, signatures, and
//! data-transfer-object shapes. Heavy IO (tokio, reqwest, sqlite) stays
//! out — this crate stays small enough that even the worker, which only
//! verifies, doesn't pay for parsers it doesn't need.
//!
//! Ported from `python/src/remote_executor/shared/`. See the plan at
//! `/home/yanweiye/.claude/plans/rust-agent-calm-flamingo.md` for the
//! invariants the byte-for-byte parity tests pin down.

pub mod canonical;
pub mod constants;
pub mod models;
pub mod pubkey;
pub mod task_sig;
pub mod verify;
pub mod wire;

#[cfg(any(feature = "signer-keyfile", feature = "signer-agent"))]
pub mod signer;
