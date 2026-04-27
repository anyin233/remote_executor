# Progress — Rust rewrite (COMPLETE)

The 12-phase Rust rewrite is finished. The original Python implementation
was removed in phase 12; commit history retains it for archaeology.

## Phases shipped

```
Phase 0   chore: bootstrap cargo workspace; relocate python tree     80f6b4c
Phase 1   feat(dragoon-proto): constants + wire + canonical + fp          e0cc8c4
Phase 2   feat(dragoon-proto): canonical task bytes (TASK-V1)             4c2ab61
Phase 3   feat(dragoon-proto): pubkey + verify + sign/verify task          5a576cc
Phase 3   feat(dragoon-proto): real ssh-agent client                       976dce8
Phase 4   feat(dragoon-proto): full DTO surface                            b5868eb
Phase 5a  feat(dragoon-server): sqlite schema + bootstrap + migrations     1aea839
Phase 5b  feat(dragoon-server): settings + storage + audit + server_keys   50b057e
Phase 5c+5d feat(dragoon-server): auth + repos + state machine             69c1969
Phase 6   feat(dragoon-server): axum + signed-request middleware + /auth/* d8a6c9e
Phase 7   feat(dragoon-server): /v1/tasks /workers /worker/*               8b6d68c
Phase 8   feat(dragoon-server): /v1/messages + admin clap subcommands      acfbfcf
Phase 9   feat(dragoon-worker): executor + collector + runner + cli         7080de7
Phase 10  feat(dragoon-ctl): full controller CLI; live e2e verified         163cff3
Phase 11  feat(xtask): cross-compile orchestrator + skill rewrite      8cce0de
Phase 12  chore: remove /python/, rewrite README                       (this)
```

## Bottom line

- 3 release binaries: `dragoon-server`, `dragoon-worker`, `dragoon-ctl`.
- 120 workspace tests; 4 are byte-for-byte fixture parity tests against
  the (now-removed) Python reference, kept as the source of truth.
- `cargo clippy --workspace --all-targets -- -D warnings` clean.
- `cargo xtask deploy-worker --host me@target` does on-demand cross-compile
  for the detected target arch (Linux x86_64 / aarch64 / armv7 musl by
  default; macOS native on a mac builder).
- Skills under `.claude/skills/` updated to reference the Rust binaries.
- Live e2e on loopback exercises the full path: server boot, worker
  registration with key exchange, ctl login + submit + status + tail +
  pull artifacts + events; task-signature rejection + cancel paths.
