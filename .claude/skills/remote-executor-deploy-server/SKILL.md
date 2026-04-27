---
name: remote-executor-deploy-server
description: Use when deploying the remote-executor SERVER on a host - bringing up uvicorn on a stable port, creating a user with TOTP+SSH-pubkey, and minting a worker register code so workers can join. Triggers on phrases like "deploy the server", "start remote-executor server", "set up the relay", "create a remote-executor user", "issue a worker register code".
---

# Deploy a remote-executor server

Bring up the public-relay component (FastAPI + SQLite + signed task dispatch
+ controller-message inbox). The server is the only host that needs an
inbound port reachable by ctl and workers.

## When to use this skill

Activate this skill if the user asks for any of:

- Standing up a fresh dragoon-server / relay
- Onboarding a user (alice / bob / ...) with TOTP + an SSH pubkey
- Issuing a one-time `register code` for a new worker
- Diagnosing a server that won't accept connections

If the user only wants to send a command, use
`remote-executor-send-command` instead. If they want to bring up a worker,
use `remote-executor-deploy-worker`.

## Prerequisites — verify before doing anything

```bash
which cargo && cargo --version    # rust toolchain (>= 1.83)
ss -ltn | grep -E '(8000|8443|8765)\s'   # the chosen port must be free
```

If Rust is missing, install with `curl -LsSf https://sh.rustup.rs | sh`.

## Step 1 — Build the binaries

```bash
cd <REPO_ROOT>
cargo build --release --workspace
# produces target/release/{dragoon-server, dragoon-worker, dragoon-ctl}
```

`<REPO_ROOT>` is wherever the workspace `Cargo.toml` lives. Verify with
`./target/release/dragoon-server --help`.

## Step 2 — Pick a data directory and write a config

The server **requires** a writable `data_dir` and listen address. The
config file accepts these keys:

```toml
[server]
data_dir   = "/var/lib/remote-executor"   # SQLite + blobs land here
bind_host  = "0.0.0.0"                    # 127.0.0.1 for local-only
bind_port  = 8765
public_url = "https://re.example.com"     # used only for QR codes / docs

[storage]
soft_quota_bytes = 53687091200
default_ttl_days = 7

[security]
session_ttl_hours = 12
worker_register_code_ttl_sec = 600
```

Save it as `<DATA_DIR>/server.toml` (any path works, but co-locating with
`data_dir` makes systemd units self-contained).

> **Do NOT** pass `--config /dev/null`. The CLI will silently fall back to
> the OS default `/var/lib/remote-executor` and crash with PermissionError
> on most systems. Always supply a real config or `--data-dir`.

## Step 3 — Start the server

**Foreground (debugging):**
```bash
dragoon-server run --config <DATA_DIR>/server.toml
```

**Background (one-shot demo):**
```bash
nohup dragoon-server run --config <DATA_DIR>/server.toml \
    > <DATA_DIR>/server.log 2>&1 &
echo $! > <DATA_DIR>/server.pid
```

**systemd (production):** drop a unit at `/etc/systemd/system/remote-executor.service`:
```ini
[Unit]
Description=remote-executor server
After=network-online.target

[Service]
Type=simple
WorkingDirectory=<REPO_ROOT>
ExecStart=/usr/local/bin/dragoon-server run --config <DATA_DIR>/server.toml
Restart=on-failure
User=remote-executor

[Install]
WantedBy=multi-user.target
```
Then `systemctl daemon-reload && systemctl enable --now remote-executor`.

## Step 4 — Health-check

```bash
# any unsigned ctl-protected endpoint should answer 401 once the server
# is listening (the middleware rejects, then the TCP layer is fine).
until curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:<PORT>/v1/workers \
        | grep -q '^401$'; do sleep 0.2; done
echo "server up"
```

The first successful boot also auto-generates the **task-signing keypair**.
Confirm with:
```bash
sqlite3 <DATA_DIR>/re.sqlite 'SELECT fingerprint FROM server_signing_key'
```
The output is `SHA256:<base64>` — workers will pin this fingerprint.

## Step 5 — Create the first user

```bash
dragoon-server user create --name alice \
    --password '<PASSWORD>' --data-dir <DATA_DIR>
```

The CLI prints:
- `TOTP secret` — record it; the user types this into Authenticator/1Password
- `Recovery codes` — show the user once and tell them to store securely

If the user already has an OpenSSH public key file, register it now:
```bash
dragoon-server user pubkey add \
    --user alice --label laptop \
    --pub /path/to/id_ed25519.pub \
    --data-dir <DATA_DIR>
```
The output is the SHA256 fingerprint — this is what gets bound to login
sessions and to every signed request.

> Without a registered SSH pubkey the user **cannot log in at all** —
> ctl→server signature verification rejects them.

## Step 6 — Mint a worker register code

For each worker that will join (each becomes a row in `workers`):

```bash
dragoon-server token issue --worker <WORKER_NAME> \
    --data-dir <DATA_DIR>
```

The output is a one-shot register code valid for 600 seconds. Hand it to
the worker host (out of band — over an existing trusted channel; do **not**
post it on chat). The worker exchanges it once for a long-lived token.

If the code expired before use: just issue a new one — it overrides the
previous code for that worker name.

## Step 7 — Tell the operator how to connect

Hand off to the user:

| Item              | Value                                          |
| ----------------- | ---------------------------------------------- |
| Server URL        | `http://<HOST>:<PORT>` or `https://<DOMAIN>`   |
| Username          | `alice`                                        |
| TOTP secret       | from step 5                                    |
| SSH key path      | the OpenSSH private key matching the pubkey    |
| Worker reg. code  | from step 6 (one-shot, 10 min TTL)             |

Now they can use `remote-executor-deploy-worker` and
`remote-executor-send-command`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `PermissionError: '/var/lib/remote-executor'` | running with default `--config /dev/null` and no write access | always pass a real config with a writable `data_dir` |
| `OSError: [Errno 98] Address already in use` | port collision | pick a different `bind_port` in the toml |
| ctl `login failed: 401` | wrong password / TOTP / not-registered fingerprint | check `server audit` (`dragoon-server audit -n 20 --data-dir <DATA_DIR>`); the audit row carries the failure reason |
| worker `init` returns `bad register code` | code expired or already consumed | issue a new code |

## Verification checklist

Before declaring "server deployed":

- [ ] `curl -sf http://<HOST>:<PORT>/openapi.json` returns the OpenAPI schema
- [ ] The DB file has `server_signing_key` populated with one row
- [ ] `server user pubkey list --user <NAME>` shows the registered key
- [ ] `server audit -n 5` shows the recent admin actions
- [ ] If using systemd, `systemctl status remote-executor` is `active (running)`
