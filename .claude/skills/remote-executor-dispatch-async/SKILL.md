---
name: remote-executor-dispatch-async
description: Use when dispatching a task to a dragoon-worker fire-and-forget — submit, return control immediately, reconcile results later via the message inbox. Triggers on "kick off X on lab-w1 and we'll check later", "fire off the build on all workers", "queue up <N> jobs and don't block", "come back to <task> when it's done", "resume monitoring tasks I dispatched earlier", any pattern where the agent shouldn't sit on `ctl tail`.
---

# Async dispatch via remote-executor

This skill is for the **fire-and-forget** flow: submit a task (or many),
record enough state to find it later, and let the agent return control
to the user instead of blocking on `ctl tail`. Reconciliation happens
through the per-user message inbox (`ctl events`), which the server
populates on every terminal state change and every worker error —
durably, in order, and survivable across ctl sessions.

## When to use this skill (vs `remote-executor-send-command`)

| If the user wants... | Use |
|---|---|
| Run a job and watch it finish right now | [`remote-executor-send-command`](../remote-executor-send-command/SKILL.md) |
| Fire off a long job and check back later | **this skill** |
| Submit the same job to many workers in parallel | **this skill** |
| Resume monitoring tasks an earlier session dispatched | **this skill** |
| Build a watchdog loop that reacts to terminal events | **this skill** |

If the server isn't up, use
[`remote-executor-deploy-server`](../remote-executor-deploy-server/SKILL.md).
If the worker doesn't exist, use
[`remote-executor-deploy-worker`](../remote-executor-deploy-worker/SKILL.md).

## Mental model

```
   submit ──▶ task queued at server ──▶ worker pulls + runs
                                              │
                                              ▼
                                        events inbox
                                       (per-user, durable)
                                              ▲
                                              │
            agent returns later, reads events --since <cursor>
```

Two facts make this safe:

1. **The inbox is durable.** Every terminal `task_state` and every
   `worker_error` lands there. Walk away for an hour, come back, and
   `ctl events` replays everything you missed in order.
2. **The cursor is per-user, not per-session.** A different ctl
   session belonging to the same user advances the same cursor —
   meaning two agents drained against the same account will race.
   Use `--no-ack` if you don't want to advance, or one of the
   bookkeeping patterns below.

The agent's job is to bridge "I dispatched task `tsk_abc`" to "this
event in the inbox refers to `tsk_abc`." That's done with a small
on-disk index file owned by the agent.

## Inputs you need

| Input | Where from |
|---|---|
| `SERVER_URL`, `USERNAME`, `PASSWORD`, `TOTP` (or live `ssh-agent`), `SSH_KEY_PATH` | same as send-command — see that skill's "Inputs" section |
| `WORKER_NAME` (or list of names) | which worker(s) to dispatch to |
| `INDEX_FILE` | path the agent will use as its own bookkeeping. Default: `~/.local/state/dragoon-agent/dispatch.jsonl` |

## Step 1 — Authenticate (same as send-command)

If `dragoon-ctl worker list` already succeeds, the session is good and
you can skip to Step 2.

```bash
TOTP=$(oathtool --base32 --totp "$TOTP_SECRET")
printf '%s\n%s\n' "$PASSWORD" "$TOTP" | \
    dragoon-ctl login --server "$SERVER_URL" --username "$USERNAME" --ssh-key "$SSH_KEY_PATH"
```

The session lives 12 h by default. Subsequent dispatch commands re-use
it automatically.

## Step 2 — Dispatch without tailing

The exact same `submit` as the synchronous skill — the difference is
that **you do not call `tail` afterwards**, and you persist the task
ID before returning.

```bash
INDEX_FILE="${INDEX_FILE:-$HOME/.local/state/dragoon-agent/dispatch.jsonl}"
mkdir -p "$(dirname "$INDEX_FILE")"

dispatch() {
    local worker=$1 cmd=$2 label=${3:-} ttl=${4:-3600}
    local tid
    tid=$(dragoon-ctl submit "$worker" \
            -c "$cmd" \
            --timeout "$ttl") || return 1
    # one JSON object per line — append-only, easy to grep
    printf '{"ts":"%s","label":"%s","worker":"%s","task_id":"%s","timeout":%d}\n' \
        "$(date -u +%FT%TZ)" "$label" "$worker" "$tid" "$ttl" \
        >> "$INDEX_FILE"
    echo "$tid"
}

# example
TID=$(dispatch lab-w1 "make -C /opt/build release" "nightly-build" 7200)
echo "dispatched: $TID"
```

> Why a flat JSONL file instead of a single JSON object: lines append
> atomically with `>>`, no merge step, no risk of corruption if a second
> dispatch happens before reading the previous one.

After this point the agent can return control. The task may complete
in seconds or hours; either way the next ctl session can pick up the
result.

## Step 3 — When to wait, and how (single session)

If the user says "kick it off and check back when done" within the
same session, don't busy-poll `ctl status`. Use the inbox with a
bounded watch:

```bash
# Wait up to 10 minutes for THIS specific TID to terminate, without
# burning a bash loop on status polls.
wait_for_tid() {
    local target=$1 deadline=$(( $(date +%s) + ${2:-600} ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        # `events` long-polls server-side for ~25s and returns whatever
        # arrived. Filter for terminal kinds matching our TID.
        line=$(dragoon-ctl events --watch --no-ack \
            | python3 -c "
import json, sys
for raw in sys.stdin:
    e = json.loads(raw)
    if e.get('task_id') == '$target' and e.get('kind') == 'task_state' \
       and e.get('state') in ('COMPLETED','FAILED','CANCELLED','TIMEOUT'):
        print(json.dumps(e)); sys.exit(0)
" )
        if [ -n "$line" ]; then echo "$line"; return 0; fi
    done
    return 124   # timed out
}

if wait_for_tid "$TID" 600; then
    echo "task terminal"
else
    echo "still running after 10 min — leaving it"
fi
```

**Important**: pass `--no-ack` here. If you ack, a *later* session
won't see the same event when it tries to reconcile. Save acking for
Step 4.

If the user explicitly said "wait until done no matter how long," the
right move is usually still **not** to wait — tell the user you'll
return when there's news, end your turn, and let them re-invoke you
later (or schedule a follow-up). Holding a CLI process open for
unbounded time is the anti-pattern this skill exists to avoid.

## Step 4 — Reconcile later (cross-session)

When the agent comes back later, read the index file, then drain the
inbox and join.

```bash
# Drain everything new (this DOES advance the per-user cursor —
# sessions using the same account share state).
dragoon-ctl events > /tmp/events.jsonl

# Join with the dispatch index.
python3 - <<'PY'
import json, pathlib

idx = pathlib.Path.home() / ".local/state/dragoon-agent/dispatch.jsonl"
events = [json.loads(l) for l in open("/tmp/events.jsonl")]
dispatched = [json.loads(l) for l in idx.read_text().splitlines() if l]

by_tid = {d["task_id"]: d for d in dispatched}
for e in events:
    tid = e.get("task_id")
    if tid in by_tid:
        d = by_tid[tid]
        print(f"{d['label']:<30} {d['worker']:<12} {e['kind']:<14} "
              f"{e.get('state','-'):<10} exit={e.get('exit_code','-')}")
PY
```

Recommended cadence: drain once when the agent starts, then either
end the turn or enter a bounded watch. Don't drain in a tight loop.

> If the user says "I dispatched some jobs an hour ago, what's the
> state?" — this Step is the answer. Read `dispatch.jsonl`, drain
> events, join, report.

## Step 5 — Bulk fan-out

Submit the same logical job to many workers without blocking on any
of them:

```bash
WORKERS=(lab-w1 lab-w2 lab-w3)
for w in "${WORKERS[@]}"; do
    dispatch "$w" "uptime; nvidia-smi -L" "fleet-health-$(date +%Y%m%d)"
done
# That's it — the index file now has one row per dispatch.
# Return control. Reconcile via Step 4 when the user comes back.
```

Submission is **per-worker FIFO** — multiple submissions to the same
worker by the same user execute in submit order, and the worker
verifies the monotonic `worker_seq` before each task. Cross-worker
ordering is not guaranteed (and shouldn't be relied on).

## Step 6 — Returning control

Tell the user clearly what state you're leaving things in. A good
end-of-turn message looks like:

```
Dispatched 3 tasks (see ~/.local/state/dragoon-agent/dispatch.jsonl):
  nightly-build       lab-w1   tsk_abc...   timeout=7200s
  nightly-build       lab-w2   tsk_def...   timeout=7200s
  nightly-build       lab-w3   tsk_ghi...   timeout=7200s

I haven't waited on these. To check progress later: re-invoke me with
"check on the dispatched tasks" — I'll drain `ctl events` and report.
```

If the agent has the ability to schedule itself (`/schedule` or
equivalent), this is a strong signal to offer one — "Want me to
/schedule a check in 30 minutes?"

## Idempotency and safety

| Concern | What to do |
|---|---|
| Re-running the same dispatch should not double-submit | Hash `(worker, command, label)` and check the index file before submitting. If a row matches and its task is still non-terminal, skip. |
| The user runs two agent sessions concurrently | Both share the same crypto session and same inbox cursor. Use `--no-ack` in Step 3, and only `events` (acking) in one place — Step 4. Otherwise events get split unpredictably. |
| The index file gets corrupted | Append-only JSONL means the worst case is one truncated last line. `python3 -c "import json; [json.loads(l) for l in open('...')]"` verifies; drop the bad line. |
| Server lost the task | Tasks live in the server DB until their TTL expires (default 30 d). If `ctl status <tid>` returns 404, the TTL passed — there's nothing to reconcile, drop the index row. |

## Recovery — "I lost the index, what now?"

If `dispatch.jsonl` is missing or the agent state is on a different
host, you can reconstruct most of it from the server side:

```bash
# Drain non-acking
dragoon-ctl events --no-ack --all > /tmp/all-events.jsonl

# Each task_state line has worker + task_id + state — that's enough
# to reason about what's still in flight.
```

Then for any non-terminal entries, `ctl status <tid>` gives full
context. The only thing you can't reconstruct is the agent-side
`label` column — it was never sent to the server.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `dispatch.jsonl` has rows but `events` returns nothing | The task hasn't terminated yet, OR a different ctl session already acked the events | Use `events --no-ack --all` to see acked-but-not-deleted entries; or call `ctl status <tid>` directly to bypass the inbox |
| `submit` returns 401 with no detail | Signed-request rejected (clock skew, expired session, fingerprint mismatch) | Check the agent host clock (±60 s of server); re-`login`; verify `ssh-agent` has the right key |
| `events --watch` returns immediately with no rows | Cursor is at HEAD and nothing has happened since | Either nothing is happening, or you're racing another session that's already drained — try `--no-ack --all` |
| `unknown worker: <NAME>` on submit | Typo or worker not registered | `ctl worker list`; deploy with `remote-executor-deploy-worker` if missing |
| Two submits to the same worker arrive out of order | Submission ordering is FIFO **per ctl session**; concurrent sessions on the same worker can interleave | If ordering matters across sessions, serialize on the dispatching side (one queue, one writer) |

## Verification checklist before ending the turn

- [ ] Each successful `submit` produced a row in `INDEX_FILE`
- [ ] No `ctl tail` is left running in the foreground
- [ ] The agent's end-of-turn message names the index file path and
      tells the user how to come back to check progress
- [ ] Any hard failures (HTTP 4xx from `submit`, missing worker, login
      failure) were surfaced to the user — not swallowed
