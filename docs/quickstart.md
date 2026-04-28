# Quickstart

A 5-minute walkthrough that gets you from "nothing installed" to
"running a command on a remote worker." Loopback only — no TLS, no
hostnames, no systemd. For production deployment, see
[deployment.md](deployment.md).

## Mental model

Three roles, two trust boundaries:

```
  ┌──────────┐  signed HTTPS   ┌──────────┐  signed HTTPS   ┌──────────┐
  │ ctl      │ ──────────────▶ │ server   │ ◀────────────── │ worker   │
  │ (laptop) │   (outbound)    │ (public) │   (outbound)    │ (lab box)│
  └──────────┘                 └──────────┘                 └──────────┘
   you, the                     the relay                    where shell
   operator                                                  payloads run
```

Both the worker and ctl initiate every connection — only the server
needs an inbound port open. Everything is signed both ways:

| From → To | Signed by | Verified by |
|---|---|---|
| ctl → server | user's SSH private key | the public key the user uploaded |
| server → worker | server's per-deployment ed25519 task key | the worker's pinned copy of that public key |

So the worker rejects forged commands even if the relay is compromised,
and the server rejects forged controller traffic even if a user's
session token leaks.

## Prerequisites

- One machine you can run three binaries on.
- `cargo` (for installing) and `oathtool` (for generating TOTP codes).
  On Debian/Ubuntu: `apt install oathtool`.
- An existing or fresh ed25519 SSH key pair you'll use for the
  controller.

## 1. Install

```bash
cargo install dragoon-server dragoon-worker dragoon-ctl
```

This drops the three binaries into `~/.cargo/bin/`. Make sure that's
on your `$PATH`.

## 2. Pick a working directory

Everything below uses `$DATA` as the demo directory. Adjust as you
like.

```bash
export DATA=/tmp/dragoon-demo
mkdir -p "$DATA"
```

## 3. Generate an SSH key for the controller

```bash
ssh-keygen -t ed25519 -f "$DATA/id" -N "" -q
```

If you already have an ed25519 or RSA-3072+ key you'd like to reuse,
skip this and point the rest of the walkthrough at it.

## 4. Write the server config

```bash
cat > "$DATA/server.toml" <<EOF
[server]
data_dir   = "$DATA/srv"
bind_host  = "127.0.0.1"
bind_port  = 8765
public_url = "http://127.0.0.1:8765"
EOF
```

`data_dir` is where the server will create its SQLite DB, audit log,
and artifact store. `public_url` is how workers/ctl will reach the
server — for loopback it matches `bind_host:bind_port`; in production
it's the HTTPS hostname clients see.

## 5. Create your user

```bash
echo hunter2 | dragoon-server user create --name alice --data-dir "$DATA/srv"
```

Output looks like:

```
TOTP secret (Base32): JBSWY3DPEHPK3PXP
Recovery codes:
  ABCD-1234-EFGH-5678
  ...
```

**Save the TOTP secret.** Either scan it into an authenticator app, or
keep it in a shell variable for the rest of this walkthrough:

```bash
TOTP_SECRET=JBSWY3DPEHPK3PXP   # paste the secret printed above
```

## 6. Upload your SSH public key

```bash
dragoon-server user pubkey add \
    --user alice \
    --pub "$DATA/id.pub" \
    --data-dir "$DATA/srv"
```

The fingerprint of this key is what every signed request will carry in
the `X-RE-Key-Fingerprint` header. The server will only accept
signatures from a key whose fingerprint matches the one bound to the
session at login time.

## 7. Issue a worker registration code

```bash
CODE=$(dragoon-server token issue --worker lab-w1 --data-dir "$DATA/srv" | awk '{print $NF}')
echo "$CODE"
```

This is a one-shot bearer code (default TTL: 1 hour) that authorizes a
**single** worker to register itself under the name `lab-w1`. After
registration the worker has a TOFU-pinned ed25519 keypair of its own;
the code is consumed.

## 8. Start the server

```bash
dragoon-server run --config "$DATA/server.toml" &
```

It logs each accepted/rejected request via `tracing`. Watch this
window — you'll see the worker register and the controller log in.

## 9. Register and start a worker

```bash
dragoon-worker init \
    --server http://127.0.0.1:8765 \
    --code "$CODE" \
    --name lab-w1 \
    --workdir "$DATA/wd" \
    --state-file "$DATA/state.json"
```

`init` does three things:

1. POSTs the registration code to the server, exchanging it for a
   permanent worker identity.
2. Pins the server's ed25519 task-signing public key to disk (TOFU).
   From now on, the worker rejects any task whose signature doesn't
   verify under this exact key.
3. Writes its own private state to `--state-file` (you'll back this up
   in production).

Then run the poll loop:

```bash
dragoon-worker run \
    --name lab-w1 \
    --state-file "$DATA/state.json" \
    --workdir "$DATA/wd" \
    --server http://127.0.0.1:8765 &
```

The worker now long-polls the server every few seconds. It's idle.

## 10. Log in from the controller

```bash
TOTP=$(oathtool --base32 --totp "$TOTP_SECRET")
printf 'hunter2\n%s\n' "$TOTP" | dragoon-ctl login \
    --server http://127.0.0.1:8765 \
    --username alice \
    --ssh-key "$DATA/id"
```

What this does:

1. Fetches a one-time challenge from `/v1/auth/challenge`.
2. Signs the challenge bytes with `$DATA/id` (or the SSH agent if you
   pass `--ssh-fingerprint` instead).
3. Posts the password + TOTP + signature to `/v1/auth/login`.
4. On success, stores a session token plus the key fingerprint in
   `~/.config/dragoon/session.json` for subsequent commands.

The session token alone isn't enough to do anything — every later
request still needs a fresh signature from the same key, plus a
non-replayable nonce and a timestamp within ±60 s.

## 11. List workers

```bash
dragoon-ctl worker list
```

You should see `lab-w1` with `status = ONLINE` and a recent
`last_seen`.

## 12. Submit a command

```bash
TID=$(dragoon-ctl submit lab-w1 -c "echo hello-from-dragoon && hostname")
echo "$TID"
```

`submit` returns immediately with a task ID. The flow:

1. Controller posts a signed task envelope to `/v1/tasks`.
2. Server signs the task with its own ed25519 task key (server →
   worker channel) and queues it on `lab-w1`'s per-worker queue.
3. The worker's next poll picks it up.
4. Worker verifies the server signature, checks the monotonic
   `worker_seq` (rejects out-of-order tasks), then forks `bash -c "..."`
   in its own process group.
5. stdout/stderr stream back to the server in chunks; the controller
   `tail` command reads from there.

## 13. Watch the output stream

```bash
dragoon-ctl tail "$TID"
```

By default this tails stdout. Use `--stream stderr` for the other
channel. Tail blocks until the task reaches a terminal state
(`COMPLETED` / `FAILED` / `CANCELED`).

## 14. Inspect status and events

```bash
dragoon-ctl status "$TID"     # exit code, timing, file count
dragoon-ctl events            # drain the per-user message inbox
```

`events` prints any `task_state` transitions, errors, or
worker-health messages that arrived since the last drain. Add
`--watch` to long-poll continuously.

## 15. (Optional) collect artifacts

`submit` accepts `--collect '<glob>'` (repeatable) to ask the worker
to bundle matching files from the task's workdir into a tarball that
ctl can download:

```bash
TID=$(dragoon-ctl submit lab-w1 \
    -c "mkdir -p out && date > out/now && uname -a > out/uname" \
    --collect 'out/*')
dragoon-ctl tail "$TID"
dragoon-ctl pull "$TID" --out ./pulled/
ls ./pulled/
```

There's also `dragoon-ctl fetch <worker> --path <abs> --glob '<glob>'`
for ad-hoc reads of a worker's filesystem outside any task — useful for
debugging.

## Cleanup

```bash
kill %1 %2          # the backgrounded server and worker
rm -rf "$DATA" ~/.config/dragoon/session.json
```

## Where to go next

- **Production deployment** — TLS, systemd, multi-worker, firewall:
  see [deployment.md](deployment.md).
- **Full CLI reference** — every subcommand and flag for the three
  binaries: see [cli.md](cli.md).
- **Architecture deep-dive** — auth model, canonical bytes, state
  machine: see [plans/2026-04-27-remote-executor-design.md](plans/2026-04-27-remote-executor-design.md).
