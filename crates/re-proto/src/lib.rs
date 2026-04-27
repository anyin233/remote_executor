//! Wire-protocol primitives shared by `re-server`, `re-worker` and `re-ctl`.
//!
//! Anything that crosses the network boundary lives here so the three
//! binaries agree byte-for-byte on canonical strings, signatures, and
//! data-transfer-object shapes. Heavy IO (tokio, reqwest, sqlite) stays
//! out — this crate stays small enough that even the worker, which only
//! verifies, doesn't pay for parsers it doesn't need.
