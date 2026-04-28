# CLI reference

Every subcommand and flag for the three binaries. Generated against
`v0.1.0`. For an end-to-end walkthrough rather than per-flag detail,
see [quickstart.md](quickstart.md).

Conventions used below:

- `<arg>` — required positional or option value.
- `[arg]` — optional.
- Admin subcommands of `dragoon-server` (`user`, `token`, `audit`)
  read the SQLite DB directly. They take **either** `--config <path>`
  pointing at the server TOML **or** `--data-dir <path>` pointing at
  the data directory, and that pair of flags is omitted from each
  individual subcommand below to cut noise — assume every admin
  subcommand accepts both.

---

## `dragoon-server`

```
dragoon-server <COMMAND>

Commands:
  run     Run the HTTP server (axum + tokio)
  user    User management
  token   Worker token management
  audit   Tail recent audit-log entries
```

### `dragoon-server run`

```
dragoon-server run --config <CONFIG>
```

| Flag | Required | Notes |
|---|---|---|
| `-c, --config <CONFIG>` | yes | Path to the server TOML config (see [deployment.md](deployment.md#3-server-config) for the schema). |

Runs in the foreground. Logs go to stdout via `tracing`. Send SIGTERM
or SIGINT for graceful shutdown.

### `dragoon-server user`

#### `user create`

```
dragoon-server user create --name <NAME> [--password <PW>]
```

| Flag | Required | Notes |
|---|---|---|
| `--name <NAME>` | yes | Username; must be unique. |
| `--password <PW>` | no | Read from stdin if omitted. |

Prints the TOTP secret (Base32) and ten one-time recovery codes —
**save these immediately**, they are not retrievable later.

#### `user revoke`

```
dragoon-server user revoke --name <NAME>
```

Soft-deletes the user. Active sessions stop working on the next
request. Reversible by re-creating with the same name (a fresh TOTP
secret is generated).

#### `user passwd`

```
dragoon-server user passwd --name <NAME>
```

Resets the user's password. Reads the new password from stdin. Does
**not** rotate the TOTP secret — for that, revoke and re-create.

#### `user pubkey add`

```
dragoon-server user pubkey add --user <USER> --pub <FILE> [--label <LABEL>]
```

Uploads an OpenSSH public key for the user. Supported algorithms:
ed25519, RSA ≥ 3072 bits.

#### `user pubkey list`

```
dragoon-server user pubkey list --user <USER>
```

Prints the user's keys with their fingerprints, labels, and
revocation status.

#### `user pubkey revoke`

```
dragoon-server user pubkey revoke --user <USER> --fingerprint <FP>
```

Revokes a single public key by fingerprint (`SHA256:...`). Sessions
bound to that fingerprint stop working on next request.

### `dragoon-server token`

#### `token issue`

```
dragoon-server token issue --worker <NAME>
```

Issues a one-shot worker registration code. Prints the code on the
last whitespace-separated field of stdout (so `awk '{print $NF}'`
picks it out).

The code expires after `security.worker_register_code_ttl_sec`
(default 1 hour) or after first use, whichever comes first.

#### `token revoke`

```
dragoon-server token revoke --worker <NAME>
```

Revokes any unused registration code for that worker name. Already-
registered workers are unaffected.

### `dragoon-server audit`

```
dragoon-server audit [-n <N>]
```

Prints the last `N` (default 20) audit-log entries from the server
DB. Each line contains the timestamp, event kind, source IP if known,
and the result with rejection reason. Useful when diagnosing
`bad_signature` errors from clients.

---

## `dragoon-worker`

```
dragoon-worker <COMMAND>

Commands:
  init    Register this worker with the server (one-shot)
  run     Run the main poll/execute loop
  status  Print the state.json contents
```

### `dragoon-worker init`

```
dragoon-worker init --server <URL> --code <CODE> --name <NAME> --workdir <DIR>
                    [--state-file <PATH>] [--no-verify-tls]
```

| Flag | Required | Notes |
|---|---|---|
| `--server <URL>` | yes | Public URL of the server, e.g. `https://dragoon.example.com`. |
| `--code <CODE>` | yes | One-shot registration code from `dragoon-server token issue`. |
| `--name <NAME>` | yes | Worker name. Must match the name the code was issued for. |
| `--workdir <DIR>` | yes | Where task payloads will run. Created if missing. |
| `--state-file <PATH>` | no | Where to persist the worker identity. Defaults to `./<name>.state.json`. |
| `--no-verify-tls` | no | **Disables** TLS cert verification. Loopback / dev only. |

Side effects on success:
- Consumes the registration code on the server.
- Writes the permanent worker identity + token to `--state-file`.
- TOFU-pins the server's task-signing public key. Re-running `init`
  against a different server (or after the server rotates its key)
  will refuse to overwrite — delete `--state-file` to force a
  re-register.

### `dragoon-worker run`

```
dragoon-worker run --name <NAME> [--state-file <PATH>] [--workdir <DIR>]
                   [--server <URL>] [--poll-interval <SEC>] [--no-verify-tls]
```

| Flag | Required | Notes |
|---|---|---|
| `--name <NAME>` | yes | Must match a previously `init`'d worker. |
| `--state-file <PATH>` | no | Defaults to `./<name>.state.json`. |
| `--workdir <DIR>` | no | Defaults to the value baked in at `init`. |
| `--server <URL>` | no | Defaults to the URL baked in at `init`. Override only if migrating. |
| `--poll-interval <SEC>` | no | Default `3`. Long-poll target between idle requests. |
| `--no-verify-tls` | no | Loopback / dev only. |

Foreground process. Runs until SIGTERM/SIGINT. Cleans up child
process groups on shutdown.

### `dragoon-worker status`

```
dragoon-worker status --name <NAME> [--state-file <PATH>]
```

Pretty-prints the state.json. Shows the server URL, worker token (the
auth bearer to the server), the pinned task-signing fingerprint, and
the last-seen `worker_seq`.

---

## `dragoon-ctl`

```
dragoon-ctl <COMMAND>

Commands:
  login    Authenticate against the server, write a session
  logout   Discard the local session
  worker   Worker queries (currently: list)
  submit   Submit a command for execution
  status   Show task metadata (state, exit code, timing)
  cancel   Cancel a queued or running task
  tail     Stream a task's stdout or stderr until it terminates
  pull     Download a completed task's collected artifacts
  fetch    Ad-hoc read of a worker's filesystem outside any task
  events   Drain or watch the per-user message inbox
  destroy  Self-destruct a worker (wipe state + workdir + binary, then exit)
```

Sessions are stored at `~/.config/dragoon/session.json` (chmod 0600).
Every authenticated subcommand below requires `dragoon-ctl login`
first.

### `dragoon-ctl login`

```
dragoon-ctl login --server <URL> --username <NAME>
                  [--ssh-key <PATH>] [--ssh-fingerprint <FP>]
                  [--no-verify-tls]
```

| Flag | Required | Notes |
|---|---|---|
| `--server <URL>` | yes | Server public URL. |
| `-u, --username <NAME>` | yes | Username. |
| `--ssh-key <PATH>` | one of | Path to an OpenSSH private key file. |
| `--ssh-fingerprint <FP>` | one of | `SHA256:...` of an identity loaded in the running `ssh-agent`. |
| `--no-verify-tls` | no | Dev only. |

Reads password (line 1) and TOTP code (line 2) from stdin. Pipe them
in:

```bash
TOTP=$(oathtool --base32 --totp "$SECRET")
printf '%s\n%s\n' "$PASSWORD" "$TOTP" | dragoon-ctl login ...
```

On success, writes `~/.config/dragoon/session.json`.

### `dragoon-ctl logout`

```
dragoon-ctl logout
```

POSTs `/v1/auth/logout` and deletes the local session file. Always
safe to call.

### `dragoon-ctl worker list`

```
dragoon-ctl worker list
```

Prints all registered workers with their status (`ONLINE` /
`OFFLINE`), `last_seen` timestamp, and current queue depth. Useful
for sanity-checking before a `submit`.

### `dragoon-ctl submit`

```
dragoon-ctl submit <WORKER> -c <CMD> [--collect <GLOB>]... [--timeout <SEC>]
                                     [--max-size <BYTES>] [--max-files <N>]
dragoon-ctl submit <WORKER> -f <FILE> [...]   # --file: send a script to execute
```

| Arg / flag | Required | Notes |
|---|---|---|
| `<WORKER>` | yes | Name of the target worker. |
| `-c <CMD>` | one of | Inline shell command. Runs as `bash -c "<CMD>"`. |
| `-f <FILE>` | one of | Local file to upload + execute (must be executable on the worker). |
| `--collect <GLOB>` | no | Repeatable. Globs (relative to the task workdir) of files to bundle into the artifact tarball. |
| `--timeout <SEC>` | no | Per-task timeout. Worker SIGTERMs the process group; SIGKILLs after a grace window. |
| `--max-size <BYTES>` | no | Refuse to collect if the bundle exceeds this. |
| `--max-files <N>` | no | Refuse to collect if the bundle has more than this many files. |

Returns the task ID. Submit is non-blocking — use `tail`, `status`,
or `events` to follow it.

### `dragoon-ctl status`

```
dragoon-ctl status <TASK_ID>
```

Prints the task's current state, exit code (if terminal),
timestamps, byte counts, and (if collected) artifact metadata.

### `dragoon-ctl cancel`

```
dragoon-ctl cancel <TASK_ID>
```

Asks the worker to SIGTERM the running process group. The worker
SIGKILLs after a grace window if the process doesn't exit. State
moves to `CANCELED`.

### `dragoon-ctl tail`

```
dragoon-ctl tail <TASK_ID> [--stream stdout|stderr]
```

Streams the task's stdout (default) or stderr from the server. Blocks
until the task is in a terminal state. Server-side tailing is
durable — disconnect and re-tail without losing data.

### `dragoon-ctl pull`

```
dragoon-ctl pull <TASK_ID> [--out <DIR>]
```

Downloads the task's artifact tarball (if any was collected) and
unpacks it under `--out` (default `.`). The tarball preserves
permissions and relative paths from the worker's task workdir.

### `dragoon-ctl fetch`

```
dragoon-ctl fetch <WORKER> --path <ABS_PATH> --glob <GLOB>
```

Ad-hoc read of files on a worker's filesystem, outside any submitted
task. The worker resolves `<ABS_PATH>` then matches `<GLOB>` under it.
Useful for debugging worker state without spawning a shell.

### `dragoon-ctl events`

```
dragoon-ctl events [--since <SEQ>] [--watch] [--all] [--no-ack]
```

| Flag | Notes |
|---|---|
| `--since <SEQ>` | Resume from a sequence number; default is whatever was acknowledged last. |
| `--watch` | Long-poll continuously instead of returning after one drain. |
| `--all` | Include events that have already been acknowledged by another ctl session. |
| `--no-ack` | Read but don't advance the acknowledgment cursor. |

Drains the per-user message inbox: `task_state` transitions, errors
emitted by workers (`bad_task_signature`, etc.), and server-issued
notifications. Acknowledged events are not re-delivered to other ctl
sessions.

### `dragoon-ctl destroy`

```
dragoon-ctl destroy <WORKER> [--keep-workdir] [--keep-state] [--keep-binary] [-y|--yes]
```

| Flag | Notes |
|---|---|
| `<WORKER>` | Name of the target worker. |
| `--keep-workdir` | Don't wipe the worker's workdir. |
| `--keep-state` | Don't wipe the worker's `state.json` (auth token + pinned key). |
| `--keep-binary` | Don't wipe the worker's running binary. |
| `-y, --yes` | Skip the interactive `yes` confirmation prompt. |

**Irreversible.** Submits a signed `self_destruct` task to the worker.
The worker verifies the signature exactly like any other task, reports
`COMPLETED` to the server, then deletes — in this order — its
workdir, state file, and own binary, then exits the process.

After the task lands, the worker is gone:

- The state file (with the auth token + the TOFU-pinned server key)
  is removed, so the worker cannot resume polling even if its binary
  somehow survives.
- The binary itself is `unlink(2)`'d. On Linux/macOS this works while
  the process is still running; the kernel keeps the inode alive
  until the process exits a moment later. On Windows the OS holds an
  exclusive lock and the binary deletion will fail (the rest of the
  cleanup still happens).
- The server's record of the worker stays for audit, but `worker
  list` will show it as offline indefinitely. To bring up a
  replacement, issue a fresh registration code with
  `dragoon-server token issue --worker <NAME>` and `init` again.

The unauthenticated case to watch for: a stolen ctl session token
alone cannot trigger destruction — every `submit` is also signed with
the user's SSH key, so loss of *both* the session and the key is
required. Loss of the server's task-signing key would let an attacker
forge tasks generally; in that scenario, `destroy` is no worse than
any other task kind.

---

## Exit codes

All three binaries follow this convention:

| Code | Meaning |
|---|---|
| `0` | Success. |
| `1` | Generic error (printed to stderr). |
| `2` | clap usage error (bad flag, missing argument). |

Specifically for `dragoon-ctl tail` and `submit`: a non-zero exit
code from the **remote task** is reported in `status`, not propagated
to the ctl exit code. If you want to gate a script on remote success,
parse `dragoon-ctl status <id>` for `exit_code = 0`.
