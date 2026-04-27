---
name: remote-executor-deploy-worker
description: Use when deploying a remote-executor WORKER (the execution agent) on a target host. Two modes - either you (the agent) are running ON that host already, or you reach it via SSH (passwordless or with key). Triggers on "deploy a worker", "register lab-w1", "join host X to the relay", "set up a worker on this machine", or "ssh into prod-1 and bring up a worker".
---

# Deploy a remote-executor worker

A worker is a long-running process that polls the server every ~3 s for
work, executes shell payloads, and streams logs/artifacts back. It needs
**outbound** HTTPS only — no inbound port required.

## When to use this skill

Activate this skill if the user asks for any of:

- Bringing up a new worker on `lab-3`, `prod-1`, etc.
- Re-registering a worker that lost its token
- Wiring a worker to a server that's already running

If the user wants to deploy the server itself, use
`remote-executor-deploy-server`. If they want to send commands, use
`remote-executor-send-command`.

## Pick a deployment mode FIRST

| Mode | Use when | How you'll run commands |
|------|----------|-------------------------|
| **A — Local** | you are the agent and you're already on the worker host | `bash -c "..."` directly via the `Bash` tool |
| **B — SSH** | you can `ssh user@host` to the worker; the user has key-based access set up | wrap each step with `ssh user@host -- "..."` or copy a one-shot bootstrap script with `scp` and run it remotely |

Confirm with the user which mode applies before continuing. If unclear,
**ask** (e.g. "Are you running me on the worker box, or should I SSH from
here? If SSH, what's the host and user?").

## Inputs you must collect up front

- `SERVER_URL`           — e.g. `http://10.0.0.5:8765` or `https://re.example.com`
- `WORKER_NAME`          — globally unique on the server (the server admin already minted a register code for this name)
- `REGISTER_CODE`        — one-shot, valid 10 minutes (from `server token issue --worker <NAME>`)
- `WORKDIR`              — where the worker will execute payloads on disk (e.g. `/home/me/exp1`)
- `STATE_FILE`           — where the worker persists token + pwd + server_pubkey (default `~/.local/state/remote-executor/<NAME>.json`)
- `PYTHON_AVAILABLE`     — confirm `python3 --version` >= 3.11 on the target

If the agent is in **Mode B (SSH)**, also collect: `SSH_USER`, `SSH_HOST`,
optional `SSH_PORT`, optional `SSH_KEY_PATH`. Verify connectivity with:
```bash
ssh -o BatchMode=yes -o ConnectTimeout=5 <SSH_USER>@<SSH_HOST> 'true' && echo OK
```

## Step 1 — Get the code onto the worker host

The worker shares the same wheel as the server. There are three options;
pick **one**:

**(a) Same filesystem**: if the repo is already accessible (mounted, NFS,
or you're in mode A), skip to step 2.

**(b) git clone** (preferred when the worker has internet + git):
```bash
ssh <SSH_USER>@<SSH_HOST> 'git clone <REPO_URL> ~/remote-executor'
```

**(c) rsync from the agent's local repo** (preferred for air-gapped):
```bash
rsync -av --exclude .venv --exclude __pycache__ <REPO_ROOT>/ \
    <SSH_USER>@<SSH_HOST>:~/remote-executor/
```

## Step 2 — Sync deps on the worker

In mode A:
```bash
cd <REPO_ROOT_ON_WORKER>
uv sync
```

In mode B:
```bash
ssh <SSH_USER>@<SSH_HOST> 'cd ~/remote-executor && uv sync'
```

If `uv` isn't on the worker, install it first:
```bash
ssh <SSH_USER>@<SSH_HOST> 'curl -LsSf https://astral.sh/uv/install.sh | sh'
```

## Step 3 — One-shot register

This exchanges the register code for a persistent worker token, **and**
generates the per-installation client keypair, **and** pins the server's
task-signing public key. All three end up in `STATE_FILE`.

Local:
```bash
mkdir -p "$(dirname <STATE_FILE>)" "<WORKDIR>"
uv run remote-executor worker init \
    --server  <SERVER_URL> \
    --code    <REGISTER_CODE> \
    --name    <WORKER_NAME> \
    --workdir <WORKDIR> \
    --state-file <STATE_FILE>
```

SSH:
```bash
ssh <SSH_USER>@<SSH_HOST> "
    mkdir -p ~/.local/state/remote-executor /home/<SSH_USER>/exp1
    cd ~/remote-executor && uv run remote-executor worker init \
        --server  <SERVER_URL> \
        --code    <REGISTER_CODE> \
        --name    <WORKER_NAME> \
        --workdir /home/<SSH_USER>/exp1 \
        --state-file ~/.local/state/remote-executor/<WORKER_NAME>.json
"
```

A successful init prints:
```
registered as worker <NAME> (id=<N>)
server task-signing fingerprint: SHA256:<...>
state: <STATE_FILE>
```

> **Sanity-check the fingerprint** out-of-band. The `SHA256:...` line is
> your TOFU pin: anyone able to MITM the init handshake could substitute a
> different server pubkey, so compare it against what the server admin
> reports (`server_signing_key.fingerprint` in the server's DB). The
> worker will refuse every signed task that doesn't match this pin.

## Step 4 — Run the worker loop (foreground first)

Run interactively to confirm the connection works:
```bash
uv run remote-executor worker run \
    --name        <WORKER_NAME> \
    --state-file  <STATE_FILE> \
    --workdir     <WORKDIR> \
    --server      <SERVER_URL> \
    --poll-interval 3
```

Expected output: `worker <NAME> starting against <SERVER_URL>` and then
silence (it's polling). Leave it running and use the
`remote-executor-send-command` skill from another shell to confirm
end-to-end task delivery before backgrounding it.

## Step 5 — Background it for production

**systemd unit** (run on the worker host, not the server):
```ini
# /etc/systemd/system/remote-executor-worker@<WORKER_NAME>.service
[Unit]
Description=remote-executor worker (%i)
After=network-online.target

[Service]
Type=simple
WorkingDirectory=<REPO_ROOT_ON_WORKER>
ExecStart=/usr/local/bin/uv run remote-executor worker run \
    --name %i \
    --state-file /var/lib/remote-executor/%i.json \
    --workdir /var/lib/remote-executor/%i-wd \
    --server <SERVER_URL>
Restart=on-failure
RestartSec=5
User=<SERVICE_USER>

[Install]
WantedBy=multi-user.target
```
```bash
systemctl daemon-reload
systemctl enable --now remote-executor-worker@<WORKER_NAME>
journalctl -u remote-executor-worker@<WORKER_NAME> -f
```

**Without systemd** (tmux is the friendliest for ad-hoc):
```bash
tmux new -d -s re-worker-<WORKER_NAME> "
    cd <REPO_ROOT_ON_WORKER> && uv run remote-executor worker run \
        --name <WORKER_NAME> \
        --state-file <STATE_FILE> \
        --workdir <WORKDIR> \
        --server <SERVER_URL>
"
tmux ls
```

## Step 6 — Verify from the server side

The fastest signal is `worker list` from any logged-in ctl:
```bash
remote-executor ctl worker list
```
The new worker should appear with `IDLE` after the first poll cycle (~3 s).
If it still says `-` after 10 s, jump to *Troubleshooting*.

## Many workers on one host — naming convention

A single host can run several worker processes; just give each one a
unique `--name` and `--workdir`. Example:
```bash
uv run remote-executor worker run --name lab-3-gpu0 --workdir ~/exp/gpu0 ...
uv run remote-executor worker run --name lab-3-gpu1 --workdir ~/exp/gpu1 ...
```

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `init`: `bad register code` | code expired (>10 min) or already used | ask the server admin to issue a new one |
| `init`: connection refused | wrong `--server` URL or server not running | `curl -sf <SERVER_URL>/openapi.json` from the worker host |
| `run`: prints "worker starting" then silent — server's `worker list` shows nothing | the worker can't reach the server (firewall, proxy) | run `curl -v <SERVER_URL>/openapi.json` on the worker host |
| ctl status shows `state=FAILED, error="bad_task_signature: ed25519 signature did not verify"` | someone tampered with `state.json`'s `server_pubkey_b64` | re-run `worker init` with a freshly-issued register code; the new init will re-pin the legitimate server pubkey |
| ctl status shows `error="out-of-order worker_seq"` | someone replayed/edited an old task or copied a stale `state.json` from another worker | `worker init` resets cleanly; otherwise edit `last_task_seq` in `state.json` to 0 only if you understand the implication |

## Verification checklist

- [ ] `state.json` exists, mode 0600, contains `worker_token`, `server_pubkey_b64`, `client_priv_pem`
- [ ] The fingerprint in `state.json` (`server_key_fingerprint`) matches the server's
- [ ] `remote-executor ctl worker list` shows the worker as `IDLE`
- [ ] A test command (see `remote-executor-send-command`) completes end-to-end
