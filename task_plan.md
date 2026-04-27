# Task Plan: Rust rewrite of remote-executor

Plan file: `/home/yanweiye/.claude/plans/rust-agent-calm-flamingo.md`

## Goal

Rewrite the Python toolkit (now under `/python/`) in Rust as three
binaries — `re-server`, `re-worker`, `re-ctl` — keeping the wire
protocol byte-for-byte stable so a Python ↔ Rust rolling migration is
possible. Worker binaries are cross-compiled on demand for the target's
detected `uname -sm`.

## Current Phase
Phase 5

## Phases

### Phase 0 — Workspace skeleton
- [x] Move Python tree to `/python/`
- [x] `Cargo.toml` workspace + `rust-toolchain.toml` + `.cargo/config.toml`
- [x] Crate skeletons: `re-proto`, `re-server`, `re-worker`, `re-ctl`, `re-testkit`, `xtask`
- [x] `.gitignore` covers Cargo + legacy Python artefacts
- [x] `cargo build --workspace` green, `cargo clippy --workspace -- -D warnings` clean
- [x] Atomic commit
- **Status:** complete

### Phase 1 — `re-proto`: constants + SSH wire + canonical request + fingerprint
- [x] `re-proto::{constants, wire, canonical, pubkey}` ported from `python/.../shared/{constants,signing}.py`
- [x] `python/scripts/dump_fixtures.py` writes `fixtures/canonical_request/cases.json` (12 cases) + `fixtures/fingerprints/cases.json` (3 cases)
- [x] Integration tests `canonical_request_parity` + `fingerprint_parity` assert byte-equivalence with Python output
- [x] 19 tests green; clippy clean; atomic commit
- **Status:** complete

### Phase 2 — `re-proto`: canonical task bytes (TASK-V1) byte-exact vs Python
- [x] `re-proto::models` minimal subset (Task, TaskKind, TaskState, TaskLimits, Artifact)
- [x] `re-proto::task_sig::canonical_task_bytes` using `BTreeMap<&str, Value>` recursively (matches Python's `sort_keys=True separators=(",",":")` byte-for-byte)
- [x] `python/scripts/dump_fixtures.py` extended with 10 canonical_task cases (command/script/fetch, multi-glob collect, unicode payload, worker_seq > 2³², default + non-default limits, control chars in payload)
- [x] Integration test `canonical_task_parity` asserts byte-equivalence
- [x] 32 tests green; clippy clean; atomic commit
- **Status:** complete

### Phase 3 — `re-proto`: pubkey parse, KeyFileSigner, AgentSigner, sign/verify task
- [x] `re-proto::pubkey::parse_pubkey_blob` (ed25519, ssh-rsa with RSA min 3072)
- [x] `re-proto::verify::verify_ssh_wire_signature` (alg cross-check, ssh-rsa rejects SHA-1 sigs)
- [x] `re-proto::signer::keyfile::KeyFileSigner` (OpenSSH private-key files, ed25519 + rsa-sha2-512)
- [x] `re-proto::signer::agent::AgentSigner` over `std::os::unix::net` (REQUEST_IDENTITIES + SIGN_REQUEST with `flags=4` for rsa-sha2-512)
- [x] `re-proto::task_sig::{sign_task, verify_task}` ed25519 round-trip
- [x] `fixtures/signatures/cases.json` for cross-language Python→Rust verify parity
- [x] 52 tests; clippy clean; atomic commits
- **Status:** complete

### Phase 4 — `re-proto`: model DTOs (Task, SignedTask, …) JSON parity
- [x] Full DTO surface ported: WorkerStatus, LogStream, WorkerInit{Request,Response}, WorkerPoll{Request,Response}, SignedTask, LogChunk, WorkerFinish, TaskSubmit, SignatureHeaders, AuthChallenge, AuthLogin{Request,Response}
- [x] `SignatureHeaders::to_headers()` renders the X-RE-* tuples
- [x] All round-trip through serde; `deny_unknown_fields` on every DTO catches drift
- [x] 54 tests; clippy clean; commit
- **Status:** complete

### Phase 5 — `re-server`: rusqlite + schema v3 + repos
- **Status:** pending

### Phase 6 — `re-server`: auth pipeline + `/v1/auth/*` (Rust ctl ↔ Python server smoke)
- **Status:** pending

### Phase 7 — `re-server`: `/v1/tasks/*`, `/v1/workers/*`, `/v1/worker/*`
- **Status:** pending

### Phase 8 — `re-server`: `/v1/messages/*` + admin clap subcommands
- **Status:** pending

### Phase 9 — `re-worker`: executor + collector + pwd_state + runner
- **Status:** pending

### Phase 10 — `re-ctl`: signer wrapper + reqwest client + clap subcommands
- **Status:** pending

### Phase 11 — `xtask deploy-worker` + release pipeline + skill update
- **Status:** pending

### Phase 12 — Cutover: remove `/python/`, drop Python from CI
- **Status:** pending

## Key invariants (frozen)

1. Canonical request: `RE-V1\n<METHOD>\n<PATH+QUERY>\n<TS>\n<NONCE>\n<BODY-SHA256 or 64 zeros>\n`
2. Canonical task: `TASK-V1\n` + JSON `sort_keys=True separators=(",",":")`
3. SSH-wire signature: `string("ssh-ed25519") || string(raw_sig)` then base64
4. Fingerprint: `SHA256:<base64-no-pad>(SHA256(pubkey_blob))`
5. ISO 8601 UTC with `Z` suffix
6. PWD marker: `__RE_PWD__:<path>\n` only counts at end (whitespace trail allowed)
7. Task ID: `tsk_` + 16-byte url-safe base64

## Decisions

| Decision | Source |
|---|---|
| `axum` server / `reqwest` client / `rustls` TLS | plan §Crate selection |
| `rusqlite + bundled` (no sqlx) | musl cross-compile cleanliness |
| Argon2id pinned `m=65536, t=3, p=4` to match argon2-cffi defaults | risk §3 |
| ssh-agent client hand-rolled with `flags=4` for rsa-sha2-512 | risk §2 |
| Python tree retained at `/python/`, deleted at Phase 12 | user decision |
| Targets v1: x86_64-musl, aarch64-musl, armv7-musl, mac native | user decision |

## Errors Encountered
| Error | Phase | Resolution |
|---|---|---|

## Notes
- Each phase ends with **green tests + atomic commit**.
- Commit messages MUST NOT include AI co-author lines (per user directive).
- Fixture files under `/fixtures/` are produced by `python/scripts/dump_fixtures.py` and are the source of truth for byte-level parity tests.
