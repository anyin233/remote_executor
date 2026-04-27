# Findings — Rust rewrite

## Source-of-truth references

- Plan file: `/home/yanweiye/.claude/plans/rust-agent-calm-flamingo.md`
- Wire-format design: `docs/plans/2026-04-27-remote-executor-design.md`
- Python implementation under `/python/src/remote_executor/` — every Rust module ports a specific Python file (mapping in plan §Critical files).

## Key invariants the Rust port must hold

(see `task_plan.md` §Key invariants — frozen since Python v3 schema)

## Crate map

| Concern | Rust crate |
|---|---|
| HTTP server | axum 0.7 + tokio + tower + tower-http |
| HTTP client | reqwest 0.12 (rustls-tls only) |
| SQLite | rusqlite 0.32 (bundled) — sync, wrapped in `spawn_blocking` |
| JSON canonical (sorted keys) | `BTreeMap<String, serde_json::Value>` recursively + `Serializer<_, CompactFormatter>` — never derive serde directly for canonical bytes |
| Argon2id | argon2 0.5, params pinned `m=65536, t=3, p=4` |
| TOTP | totp-rs (period=30, digits=6, sha1, ±1) |
| Ed25519 | ed25519-dalek 2 |
| RSA-SHA2-512 | rsa 0.9 + sha2 (RSA min 3072 bits enforced manually) |
| OpenSSH key files | ssh-key 0.6 features ed25519,rsa,encryption |
| ssh-agent protocol | hand-rolled over `tokio::net::UnixStream`, ~120 LOC, mirrors `python/.../ctl/signer.py` (op codes 11/12/13/14, RSA flag=4) |
| Process group SIGKILL | nix (`unistd::setsid` in `Command::pre_exec`, `sys::signal::killpg`); cache pgid |
| Glob | globset + walkdir |

## Risk hotspots (also see plan §Risk register)

1. **JSON sort_keys recursion** — Python sorts at every level; Rust must use `BTreeMap` recursively, not Rust structs. Phase 2 has the gating fixture.
2. **ssh-agent flags=4** — old OpenSSH ignores it and returns SHA-1 sigs; reject `ssh-rsa` from RSA keys.
3. **Argon2id parity** — pin params explicitly so fresh hashes from Rust still match the Python format.
4. **musl + bundled sqlite + ring on aarch64** — first-build linker pain; `xtask doctor` falls back to `cross`.
5. **PWD marker on bytes** — Linux paths are `[u8]`, not `str`; reverse byte scan in `extract_pwd_marker`.

## Cross-compile target list (v1)

- `x86_64-unknown-linux-musl`
- `aarch64-unknown-linux-musl`
- `armv7-unknown-linux-musleabihf`
- `x86_64-apple-darwin` / `aarch64-apple-darwin` (only on a mac builder)
