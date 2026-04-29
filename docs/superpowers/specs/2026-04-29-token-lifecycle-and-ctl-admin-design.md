# Token lifecycle hardening + ctl-side admin surface

**Date:** 2026-04-29
**Author:** brainstorm session
**Status:** Draft (pending user approval)

## 1. Motivation

Two operational gaps in the current dragoon deployment:

1. **Orphan worker rows accumulate.** `dragoon-server token issue --worker NAME`
   inserts a `workers` row carrying a `register_code_hash` and a TTL'd
   `register_code_expires`. If the operator never gets around to running
   `dragoon-worker init` on the target host, that row sticks around with
   `token_hash=NULL` forever. Re-issuing the code rotates the hash but the
   tombstone-shaped row keeps growing the table over time, and (worse)
   ctl's `worker list` view treats those rows as live targets — task
   submissions silently queue against a worker that will never appear.
2. **The admin must SSH to the server box** to issue worker register
   codes, create users, manage pubkeys, or tail the audit log. The whole
   point of the ctl → server → worker model is "the operator's laptop is
   the control plane"; today, the operator's laptop is the control plane
   for *task* dispatch but not for *administration*. That asymmetry forces
   shell access to a host that should ideally be a black-box relay.

This spec resolves both with the smallest credible surface change.

## 2. Goals / Non-goals

**Goals**

- Expired register-code rows that the worker never claimed get cleaned up
  automatically — both opportunistically (when an admin re-issues a code)
  and on a background timer.
- Every admin operation currently exposed only on `dragoon-server <subcommand>`
  is reachable via `dragoon-ctl <subcommand>` against an authenticated session.
- Bootstrap (first user, first pubkey) still works without a session,
  i.e. server-side admin CLI is preserved.

**Non-goals**

- No RBAC / `is_admin` column. Every authenticated session today can
  already submit tasks to any worker, list any worker, fetch arbitrary
  files, and trigger `self_destruct`; gating *only* token issuance behind
  RBAC would be incoherent. If we add RBAC later it spans the whole
  surface and gets its own spec.
- No bootstrap-via-ctl. The very first user and the very first pubkey
  must come from `dragoon-server user create` / `pubkey add` on the
  server host — there is no session to sign with yet.
- No bulk operations (`user list`, batch revoke). One target per call.

## 3. Orphan-worker cleanup

### 3.1 Predicate

A worker row is an orphan iff:

```sql
token_hash IS NULL
AND register_code_expires IS NOT NULL
AND register_code_expires < datetime('now')
AND last_poll_at IS NULL
AND revoked_at IS NULL
```

In English: a code was issued, the worker never claimed it, no poll has
ever come in, and the row isn't a previously-revoked worker's tombstone.
Such rows are unreachable from `lookup_by_name` only when `revoked_at`
is set; we deliberately do NOT touch revoked tombstones, which carry
last_poll_at / current_pwd history.

By construction, an orphan can have no associated tasks: tasks are
queued by ctl referring to a worker name, which today does succeed even
for unclaimed names — but no worker will ever poll them, so any such
tasks are also dead. A future iteration can sweep those too; for the
present this spec keeps the blast radius to the `workers` table.

### 3.2 Action: hard `DELETE`

Tombstoning via `revoked_at` is reserved for *registered-then-revoked*
workers, where the row carries operational history worth keeping for
audit. Orphans carry nothing — they were created by `token issue`,
nothing else. `DELETE` is the cleanest semantic and lets the operator
re-use the same name freshly.

### 3.3 Trigger 1 — lazy

`workers_repo::create_or_replace_register_code` calls
`purge_expired_orphans(&conn)` first, in the same connection. The
existing INSERT/UPDATE branch is unchanged.

### 3.4 Trigger 2 — background sweep

`serve()` spawns a tokio task (alongside the axum listener) that wakes
every `orphan_sweep_interval_sec` seconds (default `300`, settable via
the `[security]` TOML section, `0` disables) and calls the same helper.
It re-uses `state.conn` so the schema and migration story are untouched.

### 3.5 Audit

One audit row per **non-empty** sweep:

```
action = "worker.orphan_sweep"
actor  = "system"
target = NULL
metadata = { "deleted": [name1, name2, ...], "count": N, "trigger": "lazy" | "background" }
```

Empty sweeps (count=0) are silent — the timer would otherwise fill the
log every 5 minutes for the entire lifetime of the server.

### 3.6 New API in `workers_repo`

```rust
/// Delete `workers` rows whose register code expired before
/// `dragoon-worker init` ran. Returns the names of deleted rows so the
/// caller can audit.
pub fn purge_expired_orphans(conn: &Connection) -> Result<Vec<String>>;
```

Implementation: single `DELETE ... RETURNING name`; rusqlite 0.32 +
sqlite3 ≥ 3.35 support `RETURNING`.

## 4. Server admin HTTP surface

New module `crates/dragoon-server/src/routes/admin.rs`, mounted by
`app::create_app` behind the existing `signed_request` middleware. Same
auth path as `/v1/workers`, etc. — any authenticated session may call.

### 4.1 Routes

#### Token / worker

| Method & path | Maps to | Body / query | Response |
|---|---|---|---|
| `POST /v1/admin/workers/:name/token` | `dragoon-server token issue --worker NAME` | `{}` | `{ "register_code": "...", "expires_at": "...", "ttl_sec": 600 }` |
| `DELETE /v1/admin/workers/:name` | `dragoon-server token revoke --worker NAME` | — | `{ "revoked": true }` |

#### Users

| Method & path | Maps to | Body | Response |
|---|---|---|---|
| `POST /v1/admin/users` | `dragoon-server user create` | `{ "username": "...", "password": "..." }` | `{ "id": N, "totp_secret": "...", "totp_uri": "otpauth://...", "recovery_codes": [...] }` |
| `DELETE /v1/admin/users/:name` | `dragoon-server user revoke` | — | `{ "revoked": true }` |
| `POST /v1/admin/users/:name/password` | `dragoon-server user passwd` | `{ "password": "..." }` | `{ "ok": true }` |

#### Pubkeys

| Method & path | Maps to | Body | Response |
|---|---|---|---|
| `GET /v1/admin/users/:name/pubkeys` | `dragoon-server user pubkey list` | — | `[{ "fingerprint": "...", "alg": "ssh-ed25519", "label": "...", "revoked": false }, ...]` |
| `POST /v1/admin/users/:name/pubkeys` | `dragoon-server user pubkey add` | `{ "openssh_pubkey": "ssh-ed25519 AAAA... [comment]", "label": "..." }` | `{ "fingerprint": "..." }` |
| `DELETE /v1/admin/users/:name/pubkeys/:fingerprint` | `dragoon-server user pubkey revoke` | — | `{ "revoked": true }` |

#### Audit

| Method & path | Maps to | Query | Response |
|---|---|---|---|
| `GET /v1/admin/audit` | `dragoon-server audit -n N` | `?n=20` | `[{ "ts", "actor", "action", "target", "key_fingerprint", "metadata" }, ...]` |

### 4.2 Validation & errors

- `username` and `worker name` MUST match `^[a-zA-Z0-9._-]{1,64}$`. 422
  on violation. (This makes explicit a constraint that is currently
  implicit in the server-side CLI.)
- 404 if a target user / worker doesn't exist.
- 409 if `username` / `worker name` already exists. We currently surface
  rusqlite UNIQUE-constraint failures as 500; this spec tightens that
  for the new admin routes.
- 401 (existing) if the request isn't signed or the session is invalid.

### 4.3 Auditing

Every admin route emits one `audit::log` row with `actor` = the caller's
username, in the same convention used elsewhere:

| Action | Target | Notes |
|---|---|---|
| `admin.token.issue` | worker name | |
| `admin.token.revoke` | worker name | |
| `admin.user.create` | new username | |
| `admin.user.revoke` | username | |
| `admin.user.passwd` | username | |
| `admin.pubkey.add` | username | fingerprint in `key_fingerprint` column |
| `admin.pubkey.revoke` | username | fingerprint in `key_fingerprint` column |
| `worker.orphan_sweep` | — | actor = `system`, see §3.5 |

### 4.4 Sensitive transport

Two endpoints carry secrets across the wire on the response:

- `POST /v1/admin/users` returns the TOTP secret + recovery codes.
- `POST /v1/admin/users/:name/password` accepts a plaintext password in
  the request body.

Production deployments are HTTPS by design (see `docs/deployment.md`).
This spec adds a deployment-doc note that admin endpoints MUST NOT be
called over plaintext HTTP outside of loopback. Loopback HTTP is
acceptable for the quickstart demo.

## 5. ctl-side CLI

New subcommands on `dragoon-ctl`. All require `dragoon-ctl login` first.

```
dragoon-ctl token issue   <worker>
dragoon-ctl token revoke  <worker>

dragoon-ctl user create   <name> [--password PW]
dragoon-ctl user revoke   <name>
dragoon-ctl user passwd   <name>

dragoon-ctl pubkey add    <user> --pub <path> [--label L]
dragoon-ctl pubkey list   <user>
dragoon-ctl pubkey revoke <user> --fingerprint <fp>

dragoon-ctl audit [-n N]
```

Naming note: `pubkey` is at the top level on ctl, not nested under
`user`. It reads better as a noun in shell, and `dragoon-ctl user create`
is then unambiguously about user records. The server-side CLI keeps its
existing `user pubkey ...` shape unchanged.

### 5.1 Sensitive I/O on ctl

- **`user create`** — if `--password` is omitted, prompt with `rpassword`
  when stdin is a TTY; otherwise read stdin to EOF and strip trailing
  CR/LF (this is exactly what the existing server-side
  `read_password_or_prompt` does — re-use it or copy it verbatim). POST.
  On success, print:

  ```
  User created: id=42
  TOTP secret (otpauth://totp/RemoteExecutor:bob?secret=...):
    JBSWY3DPEHPK3PXP
  Recovery codes (one-shot; store somewhere safe):
    abcd-efgh
    ...
  ```

  Identical to the server-side CLI's output — operator muscle memory carries over.

- **`user passwd`** — prompt for new password the same way, POST as JSON body.

- **`pubkey add`** — read the file client-side, strip whitespace, send
  the raw OpenSSH text line. Server parses. The file path stays local;
  the wire payload is a single text line.

### 5.2 Output: `audit -n N`

Matches the existing server-side format:

```
2026-04-29T12:34:56.789Z alice  admin.token.issue  lab-w1  fp=SHA256:... {}
```

### 5.3 Client wiring

A small `admin` block of methods on `CtlClient` (≈80 LOC, in
`crates/dragoon-ctl/src/client.rs` alongside the existing methods).
Every call goes through the existing `signed_request` helper. No new
auth path, no new transport.

### 5.4 Server-side `dragoon-server` admin commands stay

Bootstrap forces it: there is no session before the first user + pubkey
exist. After bootstrap, the operator can ignore them. We don't deprecate
or remove them.

## 6. Configuration

`settings.rs` + `[security]` TOML section:

```toml
[security]
worker_register_code_ttl_sec = 600   # already exists, unchanged
orphan_sweep_interval_sec    = 300   # NEW; 0 disables the background sweep
```

No schema migration — the orphan rows live in the existing `workers`
table, the change is purely behavioural. `SCHEMA_VERSION` stays at 3.

## 7. Tests

### 7.1 `workers_repo` unit tests

- `purge_expired_orphans_deletes_only_expired_unclaimed` — set up four
  rows: (a) fresh code, (b) expired code, (c) registered worker (token_hash set),
  (d) revoked worker. Call sweep. Assert only (b) is gone.
- `purge_returns_deleted_names` — sweep returns the names so the caller can audit.
- `create_or_replace_register_code_sweeps_orphans_first` — issue code
  for `w1` with TTL=-1, then issue for `w2`; the `w1` row is gone after the second call.

### 7.2 Server route integration tests

Added under `crates/dragoon-server/tests/admin_routes.rs` using the
existing `dragoon-testkit`:

- `admin_token_issue_then_worker_init_succeeds` — full round trip:
  signed POST mints a code, simulated worker exchanges it for a token.
- `admin_token_issue_unauthenticated_rejected` — 401 without a session.
- `admin_user_create_returns_totp_and_recovery_codes`.
- `admin_user_create_duplicate_returns_409`.
- `admin_pubkey_add_then_list_then_revoke` — full lifecycle.
- `admin_audit_returns_recent_rows`.
- `admin_user_revoke_invalidates_sessions` — confirms `DELETE
  /v1/admin/users/:name` makes existing sessions unusable.

### 7.3 Background sweeper test

Spawn `serve()` against an in-memory db with
`orphan_sweep_interval_sec=1`, insert an expired orphan directly, sleep
~1.5 s, assert the row is gone. May be tagged `#[ignore]` if it proves
flaky in CI.

### 7.4 ctl client tests

Mock-server tests (matching whatever style any existing ctl tests use,
or against `build_state_in_memory`) — one per new subcommand, asserting
method/path/body and the rendered stdout.

## 8. Documentation changes

- `docs/cli.md` — add ctl subcommands with examples; note that the
  server-side admin CLI is now mostly bootstrap-only.
- `docs/deployment.md` — note that `/v1/admin/*` over plaintext HTTP is
  unsafe (recovery codes + TOTP secret cross the wire); production
  deployments must be TLS.
- `docs/quickstart.md` — minor: after the first user/pubkey are created
  server-side, subsequent worker token issuance can move to
  `dragoon-ctl token issue lab-w1`.

## 9. Rollout

Single PR. No data migration. The new HTTP surface is additive (no
existing route changes), and the orphan sweep only deletes rows that
were already useless. Operators on a pre-upgrade server lose nothing
when they upgrade — they gain admin-via-ctl and lose orphan rows that
were already invisible to them.

## 10. Open questions

None pending. RBAC was deliberately deferred (§2 non-goals); bulk admin
ops were deferred (§2 non-goals). The orphan-task sweep (cleaning up
queued tasks for never-registered workers) is a future iteration once
this lands.
