# Progress — Rust rewrite

## 2026-04-27

### Plan approved
- User approved `/home/yanweiye/.claude/plans/rust-agent-calm-flamingo.md`.
- Scope: 12 phases. Wire format frozen. Python tree retained until Phase 12.
- v1 targets: x86_64/aarch64/armv7 Linux musl + macOS native on a mac host.

### Phases 0-5a complete
- Phase 0  — workspace skeleton, python/ relocated, six crates, .cargo/config.toml. Commit `80f6b4c`.
- Phase 1  — re-proto::{constants, wire, canonical, pubkey} with 12-case canonical_request fixture vs Python. Commit `e0cc8c4`.
- Phase 2  — re-proto::task_sig + re-proto::models (minimum). 10-case canonical_task fixture (sort_keys recursive parity). Commit `4c2ab61`.
- Phase 3  — parse_pubkey_blob (ed25519 + ssh-rsa with min 3072), verify_ssh_wire_signature (rejects ssh-rsa SHA-1), KeyFileSigner, AgentSigner over std::os::unix::net (with FakeAgent test harness), sign_task/verify_task. 12-case Python ed25519 sig parity. Commits `5a576cc`, `976dce8`.
- Phase 4  — full DTO surface (WorkerInit*/Poll*, SignedTask, LogChunk, AuthLogin*, SignatureHeaders, …). Commit `b5868eb`.
- Phase 5a — re-server::db (rusqlite + schema v3 + forward migrations from v1/v2). Commit `1aea839`.

Test count: 66 across the workspace. 4 of them are byte-for-byte
fixture parity tests against the Python reference impl
(canonical_request, canonical_task, fingerprint, signature). Clippy
--workspace --all-targets clean throughout.

### Remaining scope
- Phase 5b/c/d — server settings, storage, audit, server_keys, users_repo, workers_repo, tasks_repo, messages_repo (~600 LOC).
- Phase 6 — re-server auth pipeline (argon2id verify, TOTP, sessions, signed-request middleware) + /v1/auth/* routes.
- Phase 7 — /v1/tasks/*, /v1/workers/*, /v1/worker/* routes incl. server-side task signing.
- Phase 8 — /v1/messages/* + admin clap subcommands.
- Phase 9 — re-worker (executor + collector + pwd_state + runner).
- Phase 10 — re-ctl.
- Phase 11 — xtask deploy-worker + skill update.
- Phase 12 — remove /python/.
