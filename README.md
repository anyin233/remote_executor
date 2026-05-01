# dragoon

[![crates.io: dragoon-server](https://img.shields.io/crates/v/dragoon-server.svg?label=dragoon-server)](https://crates.io/crates/dragoon-server)
[![crates.io: dragoon-worker](https://img.shields.io/crates/v/dragoon-worker.svg?label=dragoon-worker)](https://crates.io/crates/dragoon-worker)
[![crates.io: dragoon-ctl](https://img.shields.io/crates/v/dragoon-ctl.svg?label=dragoon-ctl)](https://crates.io/crates/dragoon-ctl)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

> ## ⚠️ 免责声明 / Disclaimer
>
> 本项目实现的是**任意 shell 命令的远程执行**。使用者必须对所有使用行为承担
> **全部法律责任**，包括但不限于：未经授权访问、超出授权范围的使用、违反目标主机
> 所在法域相关法律法规（含《计算机信息系统安全保护条例》《网络安全法》以及目标系统
> 所属国家／地区的同类法律）的行为。**在部署或使用本工具前，请确保你已取得对所有
> 相关主机、网络以及数据的明确合法授权。** 作者与贡献者对因使用、误用或滥用本工具
> 所产生的任何直接或间接损失、纠纷与法律后果**概不负责**。
>
> *This project performs **remote execution of arbitrary shell commands**. Users
> assume **full legal responsibility** for all usage; the authors and
> contributors disclaim any liability for damages, disputes, or legal
> consequences arising from use, misuse, or abuse of this software. Use only
> with explicit, lawful authorization for every system, network, and dataset
> involved.*

> **Disconnected Rapid Guidance Once-deployed Operational Network** — a
> public-relay command executor for long-running experiments, named
> after the Gundam SEED 浮游炮 system since the architecture is
> isomorphic: a controller pilots remote autonomous nodes that execute
> tasks under cryptographically authenticated commands.

The model is **ctl → server → worker(s)** over HTTPS: every component
connects out, so no NAT/firewall holes are needed on the worker boxes.

Three binaries, one Cargo workspace:

| Binary       | Role |
|--------------|------|
| `dragoon-server`  | Public-relay HTTP server (axum + rusqlite). The only host that needs an inbound port. |
| `dragoon-worker`  | Execution agent. Polls the server, runs shell payloads, streams logs/artifacts back. |
| `dragoon-ctl`     | Controller CLI. Submits commands, tails logs, drains the message inbox. |

## Install

From crates.io:

```bash
cargo install dragoon-server dragoon-worker dragoon-ctl
```

This drops the three binaries into `~/.cargo/bin/`. In production you
typically only install `dragoon-server` on the public host, only
`dragoon-worker` on the execution boxes, and only `dragoon-ctl` on your
laptop. There is no shared runtime — each binary is statically linked.

Build from source:

```bash
git clone https://github.com/cydia2001/dragoon
cd dragoon
cargo build --release --workspace
# produces target/release/{dragoon-server, dragoon-worker, dragoon-ctl}
```

## Documentation

| Doc | What's in it |
|---|---|
| [docs/quickstart.md](docs/quickstart.md) | 5-minute loopback walkthrough — install → first command. Start here. |
| [docs/deployment.md](docs/deployment.md) | Production: TLS, systemd units, multi-worker, firewall, backups. |
| [docs/cli.md](docs/cli.md) | Every subcommand and flag for all three binaries. |
| [docs/plans/2026-04-27-remote-executor-design.md](docs/plans/2026-04-27-remote-executor-design.md) | Full design: auth model, wire protocol, state machine. |

## Quick start (loopback, no TLS)

The minimum end-to-end demo. Run on a single box; see
[docs/quickstart.md](docs/quickstart.md) for what each step is doing
and [docs/deployment.md](docs/deployment.md) for the multi-host TLS
version.

```bash
DATA=/tmp/dragoon-demo
mkdir -p "$DATA" && ssh-keygen -t ed25519 -f "$DATA/id" -N "" -q
cat > "$DATA/server.toml" <<EOF
[server]
data_dir = "$DATA/srv"
bind_host = "127.0.0.1"
bind_port = 8765
public_url = "http://127.0.0.1:8765"
EOF

# 1. admin pipeline (one-time)
echo hunter2 | dragoon-server user create --name alice --data-dir "$DATA/srv"
# ^ records the TOTP secret printed here as $TOTP_SECRET
dragoon-server user pubkey add --user alice --pub "$DATA/id.pub" --data-dir "$DATA/srv"
CODE=$(dragoon-server token issue --worker lab-w1 --data-dir "$DATA/srv" | awk '{print $NF}')

# 2. start server
dragoon-server run --config "$DATA/server.toml" &

# 3. register + run worker (same or different box)
dragoon-worker init --server http://127.0.0.1:8765 --code "$CODE" \
    --name lab-w1 --workdir "$DATA/wd" --state-file "$DATA/state.json"
dragoon-worker run --name lab-w1 --state-file "$DATA/state.json" \
    --workdir "$DATA/wd" --server http://127.0.0.1:8765 &

# 4. controller: log in, submit, watch
TOTP=$(oathtool --base32 --totp "$TOTP_SECRET")
printf 'hunter2\n%s\n' "$TOTP" | dragoon-ctl login \
    --server http://127.0.0.1:8765 --username alice --ssh-key "$DATA/id"
dragoon-ctl worker list
TID=$(dragoon-ctl submit lab-w1 -c "echo hello-from-rust && hostname")
dragoon-ctl tail "$TID"
dragoon-ctl events
```

## Cross-compile a worker for another arch

The `xtask` cargo subcommand detects the target's arch over SSH and
builds a static musl binary against the right Rust target triple, then
scps it over and installs.

```bash
cargo xtask deploy-worker --host me@some-arm-box
# detects Linux aarch64 -> aarch64-unknown-linux-musl
# cargo build --release -p dragoon-worker --target aarch64-unknown-linux-musl
# scp -> /tmp/dragoon-worker.new.<pid> -> install -m 0755 to /usr/local/bin/dragoon-worker
```

Build all supported triples for an offline distribution:

```bash
cargo xtask release-all-triples
ls dist/   # dragoon-worker-x86_64-unknown-linux-musl
           # dragoon-worker-aarch64-unknown-linux-musl
           # dragoon-worker-armv7-unknown-linux-musleabihf
```

If a target's musl linker isn't on `PATH`, `cargo xtask doctor --triple T`
tells you what to install (`apt install musl-tools`,
`aarch64-linux-musl-cross`, etc.) — or fall back to `cargo install cross`
and use `cross build` directly.

macOS targets (`x86_64-apple-darwin`, `aarch64-apple-darwin`) only build
on a mac host — Linux→Mac cross-compilation is intentionally out of scope.

## Workspace layout

```
crates/
    dragoon-proto/   shared protocol primitives (constants, wire format,
                canonical strings, signers, models). Pure-Rust, no
                tokio/reqwest/sqlite. The byte-parity fixture tests
                live here.
    dragoon-server/  axum app + rusqlite (bundled) + argon2id + totp-rs +
                ed25519/RSA key handling. Routes:
                  /v1/auth/{challenge,login,logout}
                  /v1/workers, /v1/workers/{name}/fetch
                  /v1/tasks, /v1/tasks/{id}/{cancel,log,artifact}
                  /v1/messages, /v1/messages/ack
                  /v1/worker/{init,poll,log,finish,blob}
    dragoon-worker/  reqwest + nix (setsid + killpg) + globset + walkdir.
                Spawns bash -c in its own process group; threaded
                stdout/stderr readers; SIGTERM→grace→SIGKILL on cancel.
    dragoon-ctl/     reqwest signed-request client (KeyFileSigner or
                AgentSigner over SSH_AUTH_SOCK) + clap CLI.
    dragoon-testkit/ dev-only fixture loaders + harness.
xtask/          cross-compile orchestrator (see above).
fixtures/       JSON fixtures committed to repo; the source of truth
                for canonical_request, canonical_task, fingerprints
                and ed25519 signatures.
.claude/skills/ Project-level Claude Code skills (deploy-server,
                deploy-worker, send-command).
```

## Authentication summary

### ctl → server

Every business request must carry **all** of:

- `Authorization: Bearer <session_token>`
- `X-RE-Timestamp` (±60 s window)
- `X-RE-Nonce` (5-min one-shot)
- `X-RE-Key-Fingerprint` (must match the session-bound fp)
- `X-RE-Signature` (SSH-wire ed25519 / rsa-sha2-512 signature over the
  `RE-V1` canonical request bytes)

`KeyFileSigner` (loaded private key) and `AgentSigner` (talks the SSH
agent protocol over `SSH_AUTH_SOCK`) both produce the wire format the
server's `verify_ssh_wire_signature` accepts.

### server → worker

Every assigned task is signed by the per-server ed25519 task-signing
key. Worker pins the public key on `init` and rejects any
out-of-signature, mismatched-name, or out-of-order-seq task with
`error="bad_task_signature: <reason>"` *before* spawning a subprocess.

## License

Dual-licensed under either of:

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT license](LICENSE-MIT)

at your option.
