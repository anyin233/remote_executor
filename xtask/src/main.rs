//! Build & deploy orchestrator. Wired up in Phase 11; in Phase 0 it's a stub.
//!
//! Run via: `cargo xtask <subcommand>` once an alias is configured, or
//! `cargo run -p xtask -- <subcommand>` directly.

fn main() {
    println!("xtask v{} (skeleton — see /home/yanweiye/.claude/plans/rust-agent-calm-flamingo.md)", env!("CARGO_PKG_VERSION"));
}
