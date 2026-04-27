# Task Plan: Rust rewrite of remote-executor — COMPLETE

Plan reference: `/home/yanweiye/.claude/plans/rust-agent-calm-flamingo.md`

All 12 phases shipped. The Rust rewrite is the canonical implementation;
the Python tree was removed in phase 12.

## Phases (all complete)

| # | Description | Commit |
|---|---|---|
| 0  | Cargo workspace skeleton; relocate Python into /python/ | `80f6b4c` |
| 1  | dragoon-proto: constants + ssh wire + canonical request + fingerprint | `e0cc8c4` |
| 2  | dragoon-proto: canonical_task_bytes (TASK-V1) byte-parity vs Python | `4c2ab61` |
| 3  | dragoon-proto: pubkey, verify, KeyFileSigner, AgentSigner, sign/verify task | `5a576cc` `976dce8` |
| 4  | dragoon-proto: full DTO surface (WorkerInit*/Poll*/SignedTask/AuthLogin*/...) | `b5868eb` |
| 5a | dragoon-server: rusqlite + schema v3 + forward migrations | `1aea839` |
| 5b | dragoon-server: settings + storage + audit + server_keys | `50b057e` |
| 5c+5d | dragoon-server: auth + users_repo + workers_repo + tasks_repo + messages_repo | `69c1969` |
| 6  | dragoon-server: axum app + signed-request middleware + /v1/auth/* | `d8a6c9e` |
| 7  | dragoon-server: /v1/tasks/*, /v1/workers/*, /v1/worker/* | `8b6d68c` |
| 8  | dragoon-server: /v1/messages/* + admin clap subcommands | `acfbfcf` |
| 9  | dragoon-worker: executor (nix setsid+killpg) + collector + pwd_state + runner | `7080de7` |
| 10 | dragoon-ctl: signed http client + full clap CLI | `163cff3` |
| 11 | xtask cross-compile (deploy-worker / release-all-triples) + skill rewrite | `8cce0de` |
| 12 | Remove /python/, README rewrite, final cleanup | this commit |

## Verification

After phase 12 the following hold on a clean checkout:

```bash
cargo build --release --workspace                       # 3 binaries
cargo clippy --workspace --all-targets -- -D warnings   # clean
cargo test --workspace                                  # 120 tests pass
test ! -d python/                                       # legacy tree gone
```

Live e2e (phase 10 commit message records the full transcript) confirms:
- dragoon-server boots, accepts signed admin commands
- dragoon-worker init exchanges keys, persists state.json with the server pubkey
- dragoon-ctl login → submit → status → tail → pull → events all work
- task signing rejects bad signatures + out-of-order worker_seq
- cancel: SIGTERM → grace → SIGKILL via the cached pgid

## Wire-format invariants (frozen, fixture-tested)

1. Canonical request: `RE-V1\n<METHOD>\n<PATH+QUERY>\n<TS>\n<NONCE>\n<BODY-SHA256 or 64 zeros>\n`
2. Canonical task: `TASK-V1\n` + JSON `sort_keys=True separators=(",",":")` (rust uses `BTreeMap<&str, Value>` recursively)
3. SSH-wire signature: `string(alg) || string(raw_sig)` then base64
4. Fingerprint: `SHA256:<base64-no-pad>(SHA256(pubkey_blob))`
5. ISO 8601 UTC with `Z` suffix
6. PWD marker: `__RE_PWD__:<path>\n` — only at end, byte-level scan
7. Task ID: `tsk_` + 16-byte url-safe base64

The 4 byte-parity fixtures (`fixtures/{canonical_request,canonical_task,fingerprints,signatures}/cases.json`)
are committed JSON files generated once from the Python reference and
asserted byte-equal in the Rust port.
