---
name: remote-executor-send-command
description: Use when sending a command to a specific remote-executor worker via the controller (ctl) - login, submit, tail, cancel, pull artifacts, drain the message inbox. Triggers on "run X on lab-w1", "submit a job to <worker>", "tail logs of task tsk_...", "what's the status of <task>", "show me errors from <worker>", "fetch outputs from <worker>".
---

# Send a command via remote-executor ctl

`ctl` is the controller CLI. Every business request is signed by an SSH
private key bound to the user's session, so the agent must hold that key
(or have it loaded into `ssh-agent`).

## When to use this skill

Activate this skill if the user asks for any of:

- Run a one-off command or script on a named worker
- Tail / cancel an existing task
- Fetch artifacts a task produced
- Look at recent errors / state changes via the message inbox
- Coordinate the same job across multiple workers

If the server isn't up yet, use `remote-executor-deploy-server`. If the
worker doesn't exist, use `remote-executor-deploy-worker`.

## Inputs you must collect first

| Input | Where to get it |
|---|---|
| `SERVER_URL` | from the user (e.g. `https://re.example.com`) |
| `USERNAME` | the user's account on the server |
| `PASSWORD` | typed by the user (or from a secret manager) |
| `TOTP_SECRET` | from the user's authenticator app (only needed if you compute TOTP yourself) |
| `SSH_KEY_PATH` | OpenSSH private key whose pubkey is registered on the server |
| `WORKER_NAME` | which worker to dispatch to |

If `ssh-agent` is loaded with the right key, the user can omit
`--ssh-key` and ctl will use the agent automatically.

If the agent must compute TOTP itself (no human in the loop), make sure
`pyotp` is on the path (`uv run python -c "import pyotp"`). **Never log
the TOTP secret to a chat or PR.**

## Step 1 — Log in (one-shot per session, valid 12 h)

ctl prompts for password and TOTP code on stdin. Either type them or
pipe them. The session is saved to `~/.config/remote-executor/session.json`
(override with `REMOTE_EXECUTOR_CONFIG_DIR`).

**Interactive (a human is at the keyboard):**
```bash
remote-executor ctl login \
    --server   <SERVER_URL> \
    --username <USERNAME> \
    --ssh-key  <SSH_KEY_PATH>
# password and TOTP prompts
```

**Headless (agent driving):**
```bash
TOTP=$(uv run python -c "import pyotp; print(pyotp.TOTP('$TOTP_SECRET').now())")
printf '%s\n%s\n' "$PASSWORD" "$TOTP" | \
    remote-executor ctl login \
        --server <SERVER_URL> --username <USERNAME> \
        --ssh-key <SSH_KEY_PATH>
```

A successful login prints `logged in as <name> until <ts>`. Verify:
```bash
remote-executor ctl worker list
```

> The session token is persisted with the SSH key path; **subsequent
> commands re-use it automatically**, so you don't pass the key again.

## Step 2 — Submit a command to a specific worker

The shape:
```bash
TID=$(remote-executor ctl submit <WORKER_NAME> \
    -c "<COMMAND_OR_SHELL_LINE>" \
    --collect "<GLOB1>,<GLOB2>" \
    --timeout <SECONDS> \
    --max-files 1000 --max-size 104857600 )
echo "task_id=$TID"
```

Real examples:
```bash
# (a) one-liner with no artifact collection
TID=$(remote-executor ctl submit lab-w1 -c "uname -a && nvidia-smi -L")

# (b) a multi-line script from a file
TID=$(remote-executor ctl submit lab-w1 -f ./train.sh \
        --collect "checkpoints/*.pt,results/*.json" \
        --timeout 7200)

# (c) inline shell with output collection
TID=$(remote-executor ctl submit lab-w1 \
    -c "mkdir -p out && python -c 'open(\"out/hi.txt\",\"w\").write(\"hi\")'" \
    --collect "out/*.txt")
```

> Submission is **enqueued in order** for that worker. Each task gets a
> per-worker `worker_seq` (1, 2, 3...) which the worker verifies before
> executing — submission order == execution order even with concurrent
> submitters.

## Step 3 — Watch / inspect / pull

**Stream stdout in real time:**
```bash
remote-executor ctl tail "$TID" --stream stdout
# Ctrl-C when you've seen enough; the task keeps running.
```

**Get a structured snapshot:**
```bash
remote-executor ctl status "$TID"
# JSON: state, exit_code, final_pwd, artifacts, error, worker_seq, ...
```

**Wait for terminal:**
```bash
for _ in $(seq 1 600); do
    s=$(remote-executor ctl status "$TID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["state"])')
    case "$s" in COMPLETED|FAILED|CANCELLED|TIMEOUT) break ;; esac
    sleep 1
done
echo "final: $s"
```

**Cancel a stuck task (SIGTERM → 10 s grace → SIGKILL):**
```bash
remote-executor ctl cancel "$TID"
```

**Download every artifact the task collected:**
```bash
remote-executor ctl pull "$TID" --out ./downloads/
```

## Step 4 — Drain errors / state-change messages

The server pushes a structured message into the user's per-user inbox on
every terminal task transition AND every worker-side error. Use this
instead of polling status when you have many tasks running.

**One-shot (read everything new, then mark read):**
```bash
remote-executor ctl events
```

**Long-poll forever (good for an agent watch loop):**
```bash
remote-executor ctl events --watch
```

**Read but don't ack** (useful when reviewing the same set twice):
```bash
remote-executor ctl events --no-ack --all
```

Each line carries: id, timestamp, kind (`task_state` | `worker_error`),
worker name, task id, state, error text, original command, exit code.
Concretely the agent can rely on:

| Kind | Meaning | What to do |
|---|---|---|
| `task_state` + `state=COMPLETED` | clean exit | nothing |
| `task_state` + `state=FAILED` + `exit_code != 0` | command exited non-zero | inspect `stderr` via `ctl tail --stream stderr <TID>` |
| `worker_error` + `error="bad_task_signature: ..."` | worker's pinned server pubkey doesn't match — possible MITM, or stale `state.json` | re-run `worker init` on that host |
| `worker_error` + `error="out-of-order worker_seq..."` | sequence violation — replay or fork | inspect, then `worker init` to reset cursor |
| `worker_error` + `error="collect quota exceeded: ..."` | the task tried to gather too many / too-big files | raise `--max-files` / `--max-size`, or narrow the `--collect` glob |
| `worker_error` + `error="kill_timeout: ..."` | SIGKILL didn't reap the subprocess | usually a kernel issue on the worker host; needs OS-level intervention |

## Step 5 — Multi-worker fan-out

Submit the same job to many workers and follow them via the inbox:

```bash
WORKERS=(lab-w1 lab-w2 lab-w3)
declare -A TIDS
for w in "${WORKERS[@]}"; do
    TIDS[$w]=$(remote-executor ctl submit "$w" -c "uptime; nvidia-smi" --collect "")
done
remote-executor ctl events --watch    # one stream of ordered terminal events
```

When a `task_state` arrives, look up which worker it belongs to in
`TIDS` and act.

## Step 6 — Ad-hoc fetch (no command, just files)

Pull files from a worker without running anything:
```bash
TID=$(remote-executor ctl fetch lab-w1 --path /var/log --glob "syslog*")
# wait until COMPLETED, then:
remote-executor ctl pull "$TID" --out ./from-lab-w1/
```

## Logout / clean up

```bash
remote-executor ctl logout       # revokes the session server-side and clears local session.json
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `not logged in; run 'ctl login' first` | session file missing or session expired | re-run `ctl login` |
| `login failed: 401 ... unauthenticated` | wrong password / TOTP / pubkey not registered | check `server audit -n 5` from the server admin; the audit row tells you the exact reason |
| `unknown worker: <NAME>` on submit | typo in `WORKER_NAME` or worker not yet registered | `ctl worker list` — if the name isn't there, run `remote-executor-deploy-worker` |
| `submit` returns 401 with no detail | request signature failed (clock skew, key rotated, session expired) | check that the agent host's clock is within ±60 s of the server; re-`ctl login` if in doubt |
| `tail` blocks for 25 s and returns nothing | the task hasn't produced new bytes — it's working or stuck | poll `ctl status` to differentiate; if state=RUNNING but no output for a long time, consider `ctl cancel` and inspect |

## Verification checklist before ending the task

- [ ] `ctl worker list` lists the target worker as `IDLE` or `BUSY`
- [ ] `ctl status <TID>` reports a terminal state (or you've intentionally left a long-running task)
- [ ] If the task collected artifacts, `ctl pull` succeeded and the local checksums match
- [ ] `ctl events` is empty or every error has been surfaced to the user
