# Token lifecycle hardening + ctl-side admin surface — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `dragoon-server` self-clean expired worker register codes and expose every admin operation as a `dragoon-ctl` subcommand against an authenticated session.

**Architecture:** Two changes layered on top of the existing axum + rusqlite + signed-request stack. (1) A `purge_expired_orphans` helper called both opportunistically (on `token issue`) and from a background tokio task started in `serve()`. (2) A new `routes/admin.rs` module mounted behind the existing `signed_request` middleware, plus matching subcommands and `CtlClient` methods on the controller. No schema migration, no new auth path.

**Tech Stack:** Rust 1.83+, axum 0.7, rusqlite 0.32 (SQLite ≥ 3.35 for `RETURNING`), tokio, clap, ed25519-dalek, rpassword. Workspace already uses these — no new top-level dependencies.

**Spec:** [docs/superpowers/specs/2026-04-29-token-lifecycle-and-ctl-admin-design.md](../specs/2026-04-29-token-lifecycle-and-ctl-admin-design.md)

---

## File map

| File | Action | Purpose |
|---|---|---|
| `crates/dragoon-server/src/workers_repo.rs` | modify | Add `purge_expired_orphans` + call it from `create_or_replace_register_code` |
| `crates/dragoon-server/src/settings.rs` | modify | Add `orphan_sweep_interval_sec` field + TOML loader |
| `crates/dragoon-server/src/main.rs` | modify | Spawn background sweep task in `serve()` |
| `crates/dragoon-server/src/routes/admin.rs` | create | All `/v1/admin/*` routes |
| `crates/dragoon-server/src/routes/mod.rs` | modify | Re-export `admin` |
| `crates/dragoon-server/src/app.rs` | modify | Merge admin router |
| `crates/dragoon-server/src/lib.rs` | (no change expected) | already re-exports app/settings/repos |
| `crates/dragoon-server/tests/admin_routes.rs` | create | Integration tests for admin routes |
| `crates/dragoon-testkit/src/lib.rs` | modify | Shared `bootstrap_logged_in_alice()` helper |
| `crates/dragoon-ctl/src/client.rs` | modify | Admin methods on `CtlClient` |
| `crates/dragoon-ctl/src/main.rs` | modify | New subcommands |
| `docs/cli.md` | modify | ctl admin reference + bootstrap-only note for server CLI |
| `docs/deployment.md` | modify | TLS warning for `/v1/admin/*` |
| `docs/quickstart.md` | modify | Use `dragoon-ctl token issue` after bootstrap |

---

## Phase 1 — Orphan cleanup

### Task 1: `purge_expired_orphans` helper + lazy sweep

**Files:**
- Modify: `crates/dragoon-server/src/workers_repo.rs`

This is pure SQL + a tiny wrapper. `RETURNING` is supported by rusqlite 0.32 on SQLite ≥ 3.35.

- [ ] **Step 1: Add the failing unit tests** at the bottom of the existing `tests` module in `workers_repo.rs` (above the closing `}`):

```rust
    #[test]
    fn purge_expired_orphans_deletes_only_expired_unclaimed() {
        let c = fresh();
        // (a) fresh code — keep
        create_or_replace_register_code(&c, "fresh", 600).unwrap();
        // (b) expired code, never claimed — DELETE
        create_or_replace_register_code(&c, "expired", -1).unwrap();
        // (c) registered worker — keep
        let code = create_or_replace_register_code(&c, "live", 600).unwrap();
        let _ = finalize_register(&c, "live", &code, None).unwrap();
        // (d) revoked worker tombstone — keep
        let code = create_or_replace_register_code(&c, "revoked", 600).unwrap();
        let _ = finalize_register(&c, "revoked", &code, None).unwrap();
        revoke(&c, "revoked").unwrap();
        // also force expired register_code on the revoked row to prove
        // that revoked_at being set is what protects it
        c.execute(
            "UPDATE workers SET register_code_hash=?, register_code_expires=?
             WHERE name=?",
            rusqlite::params!["xx", "1970-01-01T00:00:00.000000Z", "revoked"],
        )
        .unwrap();

        let deleted = purge_expired_orphans(&c).unwrap();
        assert_eq!(deleted, vec!["expired".to_string()]);

        // sanity: the kept rows are still there
        let names: Vec<String> = c
            .prepare("SELECT name FROM workers ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(names, vec!["fresh", "live", "revoked"]);
    }

    #[test]
    fn purge_returns_empty_when_no_orphans() {
        let c = fresh();
        create_or_replace_register_code(&c, "fresh", 600).unwrap();
        assert!(purge_expired_orphans(&c).unwrap().is_empty());
    }

    #[test]
    fn create_or_replace_register_code_sweeps_orphans_first() {
        let c = fresh();
        create_or_replace_register_code(&c, "w1", -1).unwrap();
        // w1 is now an expired orphan. Issuing a code for w2 must remove w1.
        create_or_replace_register_code(&c, "w2", 600).unwrap();
        let names: Vec<String> = c
            .prepare("SELECT name FROM workers ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(names, vec!["w2"]);
    }
```

- [ ] **Step 2: Run the new tests — expect FAIL**

```bash
cargo test -p dragoon-server workers_repo:: -- purge create_or_replace_register_code_sweeps
```

Expected: compile error or "function not found: purge_expired_orphans".

- [ ] **Step 3: Add the helper** above the existing `pub fn lookup_by_token` in `workers_repo.rs`:

```rust
/// Delete `workers` rows whose register code expired before
/// `dragoon-worker init` ever ran. Returns the names of deleted rows so
/// the caller can audit. Does NOT touch revoked tombstones (revoked_at IS NOT NULL).
pub fn purge_expired_orphans(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "DELETE FROM workers
         WHERE token_hash IS NULL
           AND register_code_expires IS NOT NULL
           AND register_code_expires < ?
           AND last_poll_at IS NULL
           AND revoked_at IS NULL
         RETURNING name",
    )?;
    let rows = stmt
        .query_map([iso_now()], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}
```

- [ ] **Step 4: Wire the lazy sweep into `create_or_replace_register_code`**

Edit the function (around line 54): insert one line at the top of the body, before the `let code = token_urlsafe(16);` line:

```rust
pub fn create_or_replace_register_code(
    conn: &Connection,
    name: &str,
    ttl_sec: i64,
) -> Result<String> {
    let _swept = purge_expired_orphans(conn)?;   // <-- NEW
    let code = token_urlsafe(16);
    // ...rest unchanged
```

(The leading underscore lets clippy accept the unused binding without a warning. We use the return value at higher layers; `workers_repo` itself does no audit logging — that is handled in route handlers and the background task.)

- [ ] **Step 5: Run all `workers_repo` tests — expect PASS**

```bash
cargo test -p dragoon-server workers_repo
```

Expected: all green, including the three new tests.

- [ ] **Step 6: Commit**

```bash
git add crates/dragoon-server/src/workers_repo.rs
git commit -m "feat(server): purge_expired_orphans + lazy sweep on token issue"
```

---

### Task 2: Settings — `orphan_sweep_interval_sec`

**Files:**
- Modify: `crates/dragoon-server/src/settings.rs`
- Modify: `crates/dragoon-proto/src/constants.rs` (one constant)

- [ ] **Step 1: Add the failing test** in `crates/dragoon-server/src/settings.rs` `tests` module (after `loads_minimal_toml`):

```rust
    #[test]
    fn orphan_sweep_interval_default_and_override() {
        // default
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("server.toml");
        std::fs::write(
            &cfg_path,
            "[server]\ndata_dir = \"/tmp/re\"\n",
        )
        .unwrap();
        let s = Settings::from_toml_path(&cfg_path).unwrap();
        assert_eq!(s.orphan_sweep_interval_sec, 300);

        // explicit override
        std::fs::write(
            &cfg_path,
            "[server]\ndata_dir = \"/tmp/re\"\n\
             [security]\norphan_sweep_interval_sec = 17\n",
        )
        .unwrap();
        let s = Settings::from_toml_path(&cfg_path).unwrap();
        assert_eq!(s.orphan_sweep_interval_sec, 17);

        // 0 is allowed (means "disabled")
        std::fs::write(
            &cfg_path,
            "[server]\ndata_dir = \"/tmp/re\"\n\
             [security]\norphan_sweep_interval_sec = 0\n",
        )
        .unwrap();
        let s = Settings::from_toml_path(&cfg_path).unwrap();
        assert_eq!(s.orphan_sweep_interval_sec, 0);
    }
```

- [ ] **Step 2: Run — expect FAIL**

```bash
cargo test -p dragoon-server orphan_sweep_interval_default_and_override
```

Expected: compile error: "no field `orphan_sweep_interval_sec` on `Settings`".

- [ ] **Step 3: Add the constant** to `crates/dragoon-proto/src/constants.rs`. Insert after the existing `WORKER_REGISTER_CODE_TTL_SEC` line:

```rust
pub const ORPHAN_SWEEP_INTERVAL_SEC_DEFAULT: i64 = 300;
```

- [ ] **Step 4: Add the field** to `Settings` (in `crates/dragoon-server/src/settings.rs`).

In the `SecuritySection` struct (currently lines 36-40), add the field:

```rust
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecuritySection {
    session_ttl_hours: Option<i64>,
    totp_issuer: Option<String>,
    worker_register_code_ttl_sec: Option<i64>,
    orphan_sweep_interval_sec: Option<i64>,   // <-- NEW
}
```

In the `Settings` struct (currently lines 64-77), add the field:

```rust
pub struct Settings {
    pub data_dir: PathBuf,
    pub public_url: String,
    pub bind_host: String,
    pub bind_port: u16,
    pub session_ttl_hours: i64,
    pub totp_issuer: String,
    pub worker_register_code_ttl_sec: i64,
    pub orphan_sweep_interval_sec: i64,       // <-- NEW
    pub soft_quota_bytes: u64,
    pub default_ttl_days: u64,
    pub hard_min_free_pct: u32,
    pub log_long_poll_sec: f64,
    pub log_long_poll_step_sec: f64,
}
```

In `Settings::for_test`, add:

```rust
            orphan_sweep_interval_sec: constants::ORPHAN_SWEEP_INTERVAL_SEC_DEFAULT,
```

In `impl From<ConfigFile> for Settings`, add:

```rust
            orphan_sweep_interval_sec: cfg
                .security
                .orphan_sweep_interval_sec
                .unwrap_or(constants::ORPHAN_SWEEP_INTERVAL_SEC_DEFAULT),
```

- [ ] **Step 5: Run — expect PASS**

```bash
cargo test -p dragoon-server settings
```

Expected: green.

- [ ] **Step 6: Commit**

```bash
git add crates/dragoon-proto/src/constants.rs crates/dragoon-server/src/settings.rs
git commit -m "feat(server): orphan_sweep_interval_sec setting + default 300s"
```

---

### Task 3: Background sweep task in `serve()`

**Files:**
- Modify: `crates/dragoon-server/src/main.rs`
- Modify: `crates/dragoon-server/src/lib.rs` (export `audit::log` if not already public — verify before editing)

This is hard to unit-test deterministically. We add the spawn logic, then a small smoke test that runs against a non-bound app state with `interval_sec=1`.

- [ ] **Step 1: Verify `audit::log` is reachable from `main.rs`**

```bash
grep -n "pub use audit\|pub mod audit" crates/dragoon-server/src/lib.rs
```

Expected: `pub mod audit;` is already there. If not, add it.

- [ ] **Step 2: Add a smoke test** — create new file `crates/dragoon-server/tests/orphan_sweep_smoke.rs`:

```rust
//! Confirm the background sweeper actually runs and deletes orphan rows.

use std::time::Duration;
use std::sync::{Arc, Mutex};

use dragoon_server::{settings::Settings, app::build_state_in_memory, workers_repo};

#[tokio::test]
async fn background_sweep_deletes_expired_orphan() {
    let mut settings = Settings::for_test(std::path::PathBuf::from("/tmp/re-sweep-smoke"));
    settings.orphan_sweep_interval_sec = 1;
    let state = build_state_in_memory(settings).unwrap();

    {
        let conn = state.conn.lock().unwrap();
        workers_repo::create_or_replace_register_code(&conn, "ghost", -1).unwrap();
    }

    // Run the sweep loop for 2.5s — it should fire at least once.
    let conn = state.conn.clone();
    let interval = state.settings.orphan_sweep_interval_sec;
    let task = tokio::spawn(async move {
        dragoon_server::run_orphan_sweep_loop(conn, interval).await
    });
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    task.abort();

    let conn = state.conn.lock().unwrap();
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM workers WHERE name='ghost'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0, "background sweep should have removed the orphan");
}
```

- [ ] **Step 3: Run — expect FAIL** (the function doesn't exist yet)

```bash
cargo test -p dragoon-server --test orphan_sweep_smoke
```

Expected: compile error: "no function `run_orphan_sweep_loop` in crate `dragoon_server`".

- [ ] **Step 4: Add the loop** to `crates/dragoon-server/src/lib.rs`. Find the existing `pub mod audit;` line and add (in module-level position, near other `pub` items):

```rust
use std::sync::{Arc, Mutex};
use rusqlite::Connection;

/// Background loop that calls [`workers_repo::purge_expired_orphans`]
/// every `interval_sec` seconds. Emits one audit row per non-empty
/// sweep. Returns when cancelled (i.e. when the spawned task is
/// dropped); polite shutdown is handled by the runtime.
///
/// `interval_sec == 0` returns immediately (sweep disabled).
pub async fn run_orphan_sweep_loop(
    conn: Arc<Mutex<Connection>>,
    interval_sec: i64,
) {
    if interval_sec <= 0 {
        return;
    }
    let dur = std::time::Duration::from_secs(interval_sec as u64);
    let mut ticker = tokio::time::interval(dur);
    // skip the immediate tick — the lazy sweep on `token issue` already
    // covers the moment a code is rotated; the timer is for idle servers.
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let deleted = {
            let c = conn.lock().unwrap();
            match workers_repo::purge_expired_orphans(&c) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("orphan sweep failed: {e}");
                    Vec::new()
                }
            }
        };
        if deleted.is_empty() {
            continue;
        }
        let c = conn.lock().unwrap();
        let _ = audit::log(
            &c,
            Some("system"),
            "worker.orphan_sweep",
            None,
            None,
            &serde_json::json!({
                "deleted": deleted,
                "count": deleted.len(),
                "trigger": "background",
            }),
        );
    }
}
```

- [ ] **Step 5: Spawn it from `serve()`** in `crates/dragoon-server/src/main.rs`. Find the `async fn serve` near the bottom and update:

```rust
async fn serve(settings: Settings) -> Result<()> {
    let bind = format!("{}:{}", settings.bind_host, settings.bind_port);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    let state = build_state(settings)?;
    let app = create_app(state.clone());
    let sweep_conn = state.conn.clone();
    let sweep_interval = state.settings.orphan_sweep_interval_sec;
    tokio::spawn(async move {
        dragoon_server::run_orphan_sweep_loop(sweep_conn, sweep_interval).await;
    });
    tracing::info!("dragoon-server listening on {bind}");
    axum::serve(listener, app).await?;
    Ok(())
}
```

(Note: `state.clone()` is cheap — `AppState` already derives `Clone` and the inner `conn` is an `Arc<Mutex<_>>`.)

- [ ] **Step 6: Run smoke test — expect PASS**

```bash
cargo test -p dragoon-server --test orphan_sweep_smoke
```

Expected: green within ~3s.

- [ ] **Step 7: Run the full server test suite**

```bash
cargo test -p dragoon-server
```

Expected: green (no regressions in auth_routes, workers_repo, settings).

- [ ] **Step 8: Commit**

```bash
git add crates/dragoon-server/src/lib.rs crates/dragoon-server/src/main.rs crates/dragoon-server/tests/orphan_sweep_smoke.rs
git commit -m "feat(server): background orphan-sweep task wired in serve()"
```

---

## Phase 2 — Server admin HTTP surface

### Task 4: `routes/admin.rs` skeleton + name validation + login helper in testkit

**Files:**
- Create: `crates/dragoon-server/src/routes/admin.rs`
- Modify: `crates/dragoon-server/src/routes/mod.rs`
- Modify: `crates/dragoon-server/src/app.rs`
- Modify: `crates/dragoon-testkit/src/lib.rs`

This task does two things: stand up the empty admin router (mounted, all 404), and add a reusable testkit helper that yields a logged-in `AppState` plus the headers and signing key needed to make further signed requests. The next four tasks will fill in actual routes against this scaffold.

- [ ] **Step 1: Add the testkit helper.** Replace the contents of `crates/dragoon-testkit/src/lib.rs` with:

```rust
//! Fixture loaders + test harness used by every crate's integration tests.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use rand::{rngs::OsRng, RngCore};

use dragoon_proto::{
    canonical::canonical_string, constants, task_sig::ed25519_public_blob, wire::ssh_string,
};
use dragoon_server::{
    app::{build_state_in_memory, AppState},
    settings::Settings,
    users_repo,
};

/// State + everything a test needs to mint signed requests as `alice`.
pub struct LoggedInAlice {
    pub state: AppState,
    pub session_token: String,
    pub fingerprint: String,
    pub signing: SigningKey,
}

/// Build an in-memory app, create `alice` with a fresh ed25519 pubkey,
/// drive the full /v1/auth/{challenge,login} flow, and return the
/// session token + signing key. Use [`signed_headers`] on the result to
/// build per-request `X-RE-*` headers.
pub async fn bootstrap_logged_in_alice() -> LoggedInAlice {
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let settings = Settings::for_test(std::path::PathBuf::from("/tmp/re-test"));
    let state = build_state_in_memory(settings).unwrap();
    let signing = SigningKey::from_bytes(&[42u8; 32]);
    let pub_blob = ed25519_public_blob(&signing);
    let totp_secret;
    let fingerprint;
    {
        let conn = state.conn.lock().unwrap();
        users_repo::create_user(&conn, "alice", "hunter2").unwrap();
        let row = users_repo::get_user(&conn, "alice").unwrap().unwrap();
        totp_secret = row.totp_secret.clone();
        fingerprint = users_repo::add_pubkey(&conn, row.id, &pub_blob, Some("test")).unwrap();
    }
    let app = dragoon_server::app::create_app(state.clone());

    // 1) challenge
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/challenge")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let challenge = v["challenge"].as_str().unwrap().to_string();

    // 2) sign challenge (ssh-wire format)
    let raw = signing.sign(challenge.as_bytes()).to_bytes();
    let mut wire = ssh_string(b"ssh-ed25519");
    wire.extend(ssh_string(&raw));
    let sig_b64 = B64.encode(&wire);

    // 3) login
    let body_json = serde_json::json!({
        "username": "alice",
        "password": "hunter2",
        "totp_code": current_totp(&totp_secret),
        "challenge": challenge,
        "challenge_signature_b64": sig_b64,
        "key_fingerprint": fingerprint,
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body_json).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "login should succeed");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let session_token = v["session_token"].as_str().unwrap().to_string();

    LoggedInAlice {
        state,
        session_token,
        fingerprint,
        signing,
    }
}

/// Build the four `X-RE-*` headers + Authorization for a signed request.
/// Returns `(headers, body_bytes)` where `body_bytes` is what should be
/// sent in the request body — same JSON encoding the canonical hash was
/// computed over.
pub fn signed_headers(
    me: &LoggedInAlice,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> (Vec<(&'static str, String)>, Vec<u8>) {
    let body_bytes: Vec<u8> = match body {
        None => Vec::new(),
        Some(v) => serde_json::to_vec(v).unwrap(),
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce_bytes);
    let canonical = canonical_string(method, path, ts, &nonce, &body_bytes);
    let raw = me.signing.sign(&canonical).to_bytes();
    let mut wire = ssh_string(b"ssh-ed25519");
    wire.extend(ssh_string(&raw));
    let sig_b64 = B64.encode(&wire);

    let headers = vec![
        ("Authorization", format!("Bearer {}", me.session_token)),
        (constants::HDR_TIMESTAMP, ts.to_string()),
        (constants::HDR_NONCE, nonce),
        (constants::HDR_KEY_FP, me.fingerprint.clone()),
        (constants::HDR_SIG, sig_b64),
    ];
    (headers, body_bytes)
}

fn current_totp(secret_b32: &str) -> String {
    use totp_rs::{Algorithm as TotpAlg, TOTP};
    let bytes = base32_decode(secret_b32).unwrap();
    let totp = TOTP::new(TotpAlg::SHA1, 6, 1, 30, bytes).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    totp.generate(now)
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for c in s.chars() {
        if c == '=' {
            break;
        }
        let v = match c {
            'A'..='Z' => (c as u8) - b'A',
            'a'..='z' => (c as u8) - b'a',
            '2'..='7' => (c as u8) - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

```

- [ ] **Step 2: Add testkit dev-deps it needs.** Edit `crates/dragoon-testkit/Cargo.toml`:

```bash
cat crates/dragoon-testkit/Cargo.toml
```

Then ensure these are present under `[dependencies]` (workspace versions):

```toml
[dependencies]
dragoon-proto = { path = "../dragoon-proto", version = "0.1", features = ["verify"] }
dragoon-server = { path = "../dragoon-server", version = "0.1" }
axum = { workspace = true }
tower = { workspace = true }
http-body-util = "0.1"
tokio = { workspace = true }
serde_json = { workspace = true }
ed25519-dalek = { workspace = true }
sha2 = { workspace = true }
base64 = { workspace = true }
rand = { workspace = true }
totp-rs = { workspace = true }
```

(Skip any line that is already there. The point is testkit becomes a light shim around dragoon-server so dev-only tests stop duplicating boilerplate.)

- [ ] **Step 3: Verify testkit compiles**

```bash
cargo check -p dragoon-testkit
```

Expected: no errors, no warnings.

- [ ] **Step 4: Create `crates/dragoon-server/src/routes/admin.rs` skeleton**

```rust
//! `/v1/admin/*` routes — admin operations callable from any
//! authenticated session. Mirrors the `dragoon-server` admin CLI
//! verbs, so an operator can run them from `dragoon-ctl`.
//!
//! Mounted behind `signed_request` middleware in `app::create_app`.

use axum::{middleware, Router};

use crate::app::{signed_request, AppState};

/// Admin-route validation: usernames + worker names must match this.
/// Kept conservative on purpose — the existing schema places no limit
/// other than UNIQUE, but the CLI/ctl UX is much nicer with a fixed shape.
pub fn is_valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn router(state: AppState) -> Router {
    Router::new()
        // routes filled in by Tasks 5–8
        .layer(middleware::from_fn_with_state(state.clone(), signed_request))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_validation() {
        assert!(is_valid_name("alice"));
        assert!(is_valid_name("lab-w1"));
        assert!(is_valid_name("foo.bar_baz-3"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name(&"a".repeat(65)));
        assert!(!is_valid_name("has space"));
        assert!(!is_valid_name("slash/in"));
        assert!(!is_valid_name("emoji😅"));
    }
}
```

- [ ] **Step 5: Wire it into `routes/mod.rs`**

```bash
cat crates/dragoon-server/src/routes/mod.rs
```

Add a new line:

```rust
pub mod admin;
```

Match the existing module list shape (probably each is just `pub mod NAME;`).

- [ ] **Step 6: Merge into `app::create_app`** in `crates/dragoon-server/src/app.rs`. Find:

```rust
        .merge(routes::workers::router(state.clone()))
```

Add right after it:

```rust
        .merge(routes::admin::router(state.clone()))
```

- [ ] **Step 7: Run `cargo check` and the unit test**

```bash
cargo check -p dragoon-server
cargo test -p dragoon-server admin::tests::name_validation
```

Expected: both green.

- [ ] **Step 8: Commit**

```bash
git add crates/dragoon-testkit crates/dragoon-server/src/routes/admin.rs crates/dragoon-server/src/routes/mod.rs crates/dragoon-server/src/app.rs
git commit -m "feat(server): /v1/admin router skeleton + testkit signed-request helper"
```

---

### Task 5: Token routes — issue + revoke

**Files:**
- Modify: `crates/dragoon-server/src/routes/admin.rs`
- Create: `crates/dragoon-server/tests/admin_routes.rs`

- [ ] **Step 1: Write the failing integration tests** in a new file `crates/dragoon-server/tests/admin_routes.rs`:

```rust
//! Integration tests for /v1/admin/* against the real axum app.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use dragoon_server::app::create_app;
use dragoon_testkit::{bootstrap_logged_in_alice, signed_headers};

async fn signed_call(
    me: &dragoon_testkit::LoggedInAlice,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let app = create_app(me.state.clone());
    let (headers, body_bytes) = signed_headers(me, method, path, body);
    let mut req = Request::builder()
        .method(method)
        .uri(path);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    if !body_bytes.is_empty() {
        req = req.header(header::CONTENT_TYPE, "application/json");
    }
    let resp = app
        .oneshot(req.body(Body::from(body_bytes)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, v)
}

#[tokio::test]
async fn admin_token_issue_and_revoke() {
    let me = bootstrap_logged_in_alice().await;
    let body = serde_json::json!({});
    let (s, v) = signed_call(&me, "POST", "/v1/admin/workers/lab-w1/token", Some(&body)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["register_code"].as_str().is_some());
    assert!(v["expires_at"].as_str().is_some());
    assert_eq!(v["ttl_sec"].as_i64(), Some(600));

    let (s, v) = signed_call(&me, "DELETE", "/v1/admin/workers/lab-w1", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["revoked"].as_bool(), Some(true));
}

#[tokio::test]
async fn admin_token_issue_invalid_name_returns_422() {
    let me = bootstrap_logged_in_alice().await;
    let body = serde_json::json!({});
    // `bad!name` survives axum's path matching as a single segment; our
    // is_valid_name() rejects the `!` and we reply 422.
    let (s, _) = signed_call(&me, "POST", "/v1/admin/workers/bad!name/token", Some(&body)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn admin_token_issue_unauthenticated_rejected() {
    let me = bootstrap_logged_in_alice().await;
    // call with no Authorization header
    let app = create_app(me.state.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/admin/workers/lab-w1/token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
```

- [ ] **Step 2: Run — expect FAIL**

```bash
cargo test -p dragoon-server --test admin_routes admin_token
```

Expected: 404s (route not yet defined) → assertion failures.

- [ ] **Step 3: Add the route handlers** to `routes/admin.rs`. Replace the `router` body and add handlers:

```rust
use axum::{
    extract::{Path, State},
    http::StatusCode,
    middleware,
    routing::{delete, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    app::{signed_request, username_for, AppState, SignedSession},
    audit, workers_repo,
};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/v1/admin/workers/:name/token",
            post(token_issue),
        )
        .route(
            "/v1/admin/workers/:name",
            delete(worker_revoke),
        )
        .layer(middleware::from_fn_with_state(state.clone(), signed_request))
        .with_state(state)
}

async fn token_issue(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(sess): Extension<SignedSession>,
    Json(_body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    if !is_valid_name(&name) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let conn = state.conn.lock().unwrap();
    let ttl = state.settings.worker_register_code_ttl_sec;
    let code = workers_repo::create_or_replace_register_code(&conn, &name, ttl)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let expires_at = chrono::Utc::now()
        + chrono::Duration::seconds(ttl);
    let username = username_for(&conn, sess.0.user_id);
    let _ = audit::log(
        &conn,
        Some(&username),
        "admin.token.issue",
        Some(&name),
        Some(&sess.0.fingerprint),
        &json!({}),
    );
    Ok(Json(json!({
        "register_code": code,
        "expires_at": expires_at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        "ttl_sec": ttl,
    })))
}

async fn worker_revoke(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(sess): Extension<SignedSession>,
) -> Result<Json<Value>, StatusCode> {
    if !is_valid_name(&name) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let conn = state.conn.lock().unwrap();
    workers_repo::revoke(&conn, &name).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let username = username_for(&conn, sess.0.user_id);
    let _ = audit::log(
        &conn,
        Some(&username),
        "admin.token.revoke",
        Some(&name),
        Some(&sess.0.fingerprint),
        &json!({}),
    );
    Ok(Json(json!({"revoked": true})))
}
```

The `Json<Value>` extractor accepts an empty `{}` body. Note: as additional handlers are added in Tasks 6–8, **merge their `use` statements** into the single import block at the top of `admin.rs` rather than duplicating — `use axum::routing::{delete, get, post}` rather than three separate lines.

- [ ] **Step 4: Run — expect PASS**

```bash
cargo test -p dragoon-server --test admin_routes admin_token
```

Expected: all three new tests green. The 422 case relies on axum's path matching not rejecting `%20` first; if axum normalizes the path before our handler runs, the request will instead 404 the route. In that case adjust the test to use a name like `bad!` (which axum WILL pass through to our handler) and re-run.

- [ ] **Step 5: Commit**

```bash
git add crates/dragoon-server/src/routes/admin.rs crates/dragoon-server/tests/admin_routes.rs
git commit -m "feat(server): /v1/admin/workers token-issue + revoke routes"
```

---

### Task 6: User routes — create + revoke + passwd

**Files:**
- Modify: `crates/dragoon-server/src/routes/admin.rs`
- Modify: `crates/dragoon-server/tests/admin_routes.rs`

- [ ] **Step 1: Append integration tests** to `tests/admin_routes.rs`:

```rust
#[tokio::test]
async fn admin_user_create_returns_totp_and_recovery_codes() {
    let me = bootstrap_logged_in_alice().await;
    let body = serde_json::json!({"username": "bob", "password": "pw"});
    let (s, v) = signed_call(&me, "POST", "/v1/admin/users", Some(&body)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["id"].as_i64().unwrap() > 0);
    assert!(!v["totp_secret"].as_str().unwrap().is_empty());
    assert!(v["totp_uri"].as_str().unwrap().starts_with("otpauth://totp/"));
    assert_eq!(v["recovery_codes"].as_array().unwrap().len(), 10);
}

#[tokio::test]
async fn admin_user_create_duplicate_returns_409() {
    let me = bootstrap_logged_in_alice().await;
    let body = serde_json::json!({"username": "alice", "password": "pw"});
    let (s, _) = signed_call(&me, "POST", "/v1/admin/users", Some(&body)).await;
    assert_eq!(s, StatusCode::CONFLICT);
}

#[tokio::test]
async fn admin_user_revoke_invalidates_sessions() {
    let me = bootstrap_logged_in_alice().await;
    // first create bob then revoke him
    let body = serde_json::json!({"username": "bob", "password": "pw"});
    let (s, _) = signed_call(&me, "POST", "/v1/admin/users", Some(&body)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = signed_call(&me, "DELETE", "/v1/admin/users/bob", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["revoked"].as_bool(), Some(true));
    let conn = me.state.conn.lock().unwrap();
    let row = dragoon_server::users_repo::get_user(&conn, "bob").unwrap().unwrap();
    assert!(row.revoked_at.is_some());
}

#[tokio::test]
async fn admin_user_passwd_changes_hash() {
    let me = bootstrap_logged_in_alice().await;
    let body = serde_json::json!({"username": "bob", "password": "old"});
    let (s, _) = signed_call(&me, "POST", "/v1/admin/users", Some(&body)).await;
    assert_eq!(s, StatusCode::OK);

    let body = serde_json::json!({"password": "new"});
    let (s, v) = signed_call(&me, "POST", "/v1/admin/users/bob/password", Some(&body)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ok"].as_bool(), Some(true));

    let conn = me.state.conn.lock().unwrap();
    let row = dragoon_server::users_repo::get_user(&conn, "bob").unwrap().unwrap();
    assert!(dragoon_server::auth::verify_password("new", &row.password_hash));
    assert!(!dragoon_server::auth::verify_password("old", &row.password_hash));
}
```

(`dragoon_server::auth` may not currently be public. If `cargo check` complains, surface `pub use auth;` in `lib.rs`. Verify with `grep "pub mod auth" crates/dragoon-server/src/lib.rs` first.)

- [ ] **Step 2: Run — expect FAIL**

```bash
cargo test -p dragoon-server --test admin_routes admin_user
```

Expected: route 404s.

- [ ] **Step 3: Add handlers** to `routes/admin.rs`. Add to imports:

```rust
use axum::routing::get;
use crate::users_repo;
```

Add a helper to detect SQLite UNIQUE-constraint violations near the top of the module:

```rust
fn is_unique_violation(e: &anyhow::Error) -> bool {
    e.chain()
        .filter_map(|c| c.downcast_ref::<rusqlite::Error>())
        .any(|re| matches!(re, rusqlite::Error::SqliteFailure(f, _) if f.extended_code == 2067 || f.extended_code == 1555))
}
```

Add the three handlers and register them in `router`:

```rust
#[derive(Debug, Deserialize)]
struct UserCreateBody {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct PasswordBody {
    password: String,
}

async fn user_create(
    State(state): State<AppState>,
    Extension(sess): Extension<SignedSession>,
    Json(body): Json<UserCreateBody>,
) -> Result<Json<Value>, StatusCode> {
    if !is_valid_name(&body.username) || body.password.is_empty() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let conn = state.conn.lock().unwrap();
    let result = users_repo::create_user(&conn, &body.username, &body.password);
    let (uid, secret, codes) = match result {
        Ok(v) => v,
        Err(e) if is_unique_violation(&e) => return Err(StatusCode::CONFLICT),
        Err(_) => return Err(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let actor = username_for(&conn, sess.0.user_id);
    let _ = audit::log(
        &conn,
        Some(&actor),
        "admin.user.create",
        Some(&body.username),
        Some(&sess.0.fingerprint),
        &json!({}),
    );
    let totp_uri = format!(
        "otpauth://totp/{}:{}?secret={}",
        state.settings.totp_issuer, body.username, secret
    );
    Ok(Json(json!({
        "id": uid,
        "totp_secret": secret,
        "totp_uri": totp_uri,
        "recovery_codes": codes,
    })))
}

async fn user_revoke(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(sess): Extension<SignedSession>,
) -> Result<Json<Value>, StatusCode> {
    if !is_valid_name(&name) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let conn = state.conn.lock().unwrap();
    users_repo::revoke_user(&conn, &name).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let actor = username_for(&conn, sess.0.user_id);
    let _ = audit::log(
        &conn,
        Some(&actor),
        "admin.user.revoke",
        Some(&name),
        Some(&sess.0.fingerprint),
        &json!({}),
    );
    Ok(Json(json!({"revoked": true})))
}

async fn user_passwd(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(sess): Extension<SignedSession>,
    Json(body): Json<PasswordBody>,
) -> Result<Json<Value>, StatusCode> {
    if !is_valid_name(&name) || body.password.is_empty() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let conn = state.conn.lock().unwrap();
    if users_repo::get_user(&conn, &name)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .is_none()
    {
        return Err(StatusCode::NOT_FOUND);
    }
    users_repo::set_password(&conn, &name, &body.password)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let actor = username_for(&conn, sess.0.user_id);
    let _ = audit::log(
        &conn,
        Some(&actor),
        "admin.user.passwd",
        Some(&name),
        Some(&sess.0.fingerprint),
        &json!({}),
    );
    Ok(Json(json!({"ok": true})))
}
```

Update `router`:

```rust
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/admin/workers/:name/token", post(token_issue))
        .route("/v1/admin/workers/:name", delete(worker_revoke))
        .route("/v1/admin/users", post(user_create))
        .route("/v1/admin/users/:name", delete(user_revoke))
        .route("/v1/admin/users/:name/password", post(user_passwd))
        .layer(middleware::from_fn_with_state(state.clone(), signed_request))
        .with_state(state)
}
```

- [ ] **Step 4: Run — expect PASS**

```bash
cargo test -p dragoon-server --test admin_routes admin_user
```

Expected: all four green. If `auth::verify_password` isn't public, add `pub mod auth;` to `lib.rs` (it likely already is — check first).

- [ ] **Step 5: Commit**

```bash
git add crates/dragoon-server/src/routes/admin.rs crates/dragoon-server/tests/admin_routes.rs crates/dragoon-server/src/lib.rs
git commit -m "feat(server): /v1/admin/users create+revoke+password routes"
```

---

### Task 7: Pubkey routes — add + list + revoke

**Files:**
- Modify: `crates/dragoon-server/src/routes/admin.rs`
- Modify: `crates/dragoon-server/tests/admin_routes.rs`

- [ ] **Step 1: Append integration tests**:

```rust
#[tokio::test]
async fn admin_pubkey_add_then_list_then_revoke() {
    use ed25519_dalek::SigningKey;
    use dragoon_proto::task_sig::ed25519_public_blob;
    use base64::Engine;
    let me = bootstrap_logged_in_alice().await;

    let blob = ed25519_public_blob(&SigningKey::from_bytes(&[7u8; 32]));
    let openssh_b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    let openssh_line = format!("ssh-ed25519 {} extra@host", openssh_b64);

    // ADD
    let body = serde_json::json!({
        "openssh_pubkey": openssh_line,
        "label": "laptop",
    });
    let (s, v) = signed_call(&me, "POST", "/v1/admin/users/alice/pubkeys", Some(&body)).await;
    assert_eq!(s, StatusCode::OK);
    let fp = v["fingerprint"].as_str().unwrap().to_string();
    assert!(fp.starts_with("SHA256:"));

    // LIST
    let (s, v) = signed_call(&me, "GET", "/v1/admin/users/alice/pubkeys", None).await;
    assert_eq!(s, StatusCode::OK);
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 2); // bootstrap key + the one we just added
    let labels: Vec<&str> = arr
        .iter()
        .map(|e| e["label"].as_str().unwrap_or(""))
        .collect();
    assert!(labels.contains(&"laptop"));

    // REVOKE
    let path = format!("/v1/admin/users/alice/pubkeys/{}", fp);
    let (s, v) = signed_call(&me, "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["revoked"].as_bool(), Some(true));
}

#[tokio::test]
async fn admin_pubkey_add_unknown_user_404() {
    use ed25519_dalek::SigningKey;
    use dragoon_proto::task_sig::ed25519_public_blob;
    use base64::Engine;
    let me = bootstrap_logged_in_alice().await;
    let blob = ed25519_public_blob(&SigningKey::from_bytes(&[8u8; 32]));
    let line = format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(&blob)
    );
    let body = serde_json::json!({"openssh_pubkey": line});
    let (s, _) = signed_call(&me, "POST", "/v1/admin/users/ghost/pubkeys", Some(&body)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
```

- [ ] **Step 2: Run — expect FAIL**

```bash
cargo test -p dragoon-server --test admin_routes admin_pubkey
```

Expected: 404s on the routes themselves.

- [ ] **Step 3: Add handlers** to `admin.rs`. At the top, add:

```rust
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use dragoon_proto::pubkey::parse_pubkey_blob;
```

Add the three handlers:

```rust
#[derive(Debug, Deserialize)]
struct PubkeyAddBody {
    openssh_pubkey: String,
    #[serde(default)]
    label: Option<String>,
}

async fn pubkey_add(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(sess): Extension<SignedSession>,
    Json(body): Json<PubkeyAddBody>,
) -> Result<Json<Value>, StatusCode> {
    if !is_valid_name(&name) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let parts: Vec<&str> = body.openssh_pubkey.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let blob = B64
        .decode(parts[1].as_bytes())
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    if parse_pubkey_blob(&blob).is_err() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let conn = state.conn.lock().unwrap();
    let user = users_repo::get_user(&conn, &name)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let fp = users_repo::add_pubkey(&conn, user.id, &blob, body.label.as_deref())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let actor = username_for(&conn, sess.0.user_id);
    let _ = audit::log(
        &conn,
        Some(&actor),
        "admin.pubkey.add",
        Some(&name),
        Some(&fp),
        &json!({}),
    );
    Ok(Json(json!({"fingerprint": fp})))
}

async fn pubkey_list(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(_sess): Extension<SignedSession>,
) -> Result<Json<Vec<Value>>, StatusCode> {
    if !is_valid_name(&name) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let conn = state.conn.lock().unwrap();
    let user = users_repo::get_user(&conn, &name)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let rows = users_repo::list_pubkeys(&conn, user.id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(
        rows.into_iter()
            .map(|k| {
                json!({
                    "fingerprint": k.fingerprint,
                    "alg": k.alg,
                    "label": k.label,
                    "added_at": k.added_at,
                    "revoked": k.revoked_at.is_some(),
                })
            })
            .collect(),
    ))
}

async fn pubkey_revoke(
    State(state): State<AppState>,
    Path((name, fp)): Path<(String, String)>,
    Extension(sess): Extension<SignedSession>,
) -> Result<Json<Value>, StatusCode> {
    if !is_valid_name(&name) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let conn = state.conn.lock().unwrap();
    let user = users_repo::get_user(&conn, &name)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let ok = users_repo::revoke_pubkey(&conn, user.id, &fp)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !ok {
        return Err(StatusCode::NOT_FOUND);
    }
    let actor = username_for(&conn, sess.0.user_id);
    let _ = audit::log(
        &conn,
        Some(&actor),
        "admin.pubkey.revoke",
        Some(&name),
        Some(&fp),
        &json!({}),
    );
    Ok(Json(json!({"revoked": true})))
}
```

Wire them in:

```rust
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/admin/workers/:name/token", post(token_issue))
        .route("/v1/admin/workers/:name", delete(worker_revoke))
        .route("/v1/admin/users", post(user_create))
        .route("/v1/admin/users/:name", delete(user_revoke))
        .route("/v1/admin/users/:name/password", post(user_passwd))
        .route("/v1/admin/users/:name/pubkeys", get(pubkey_list).post(pubkey_add))
        .route("/v1/admin/users/:name/pubkeys/:fingerprint", delete(pubkey_revoke))
        .layer(middleware::from_fn_with_state(state.clone(), signed_request))
        .with_state(state)
}
```

- [ ] **Step 4: Run — expect PASS**

```bash
cargo test -p dragoon-server --test admin_routes admin_pubkey
```

Expected: both green. Note: the `:fingerprint` path param contains a colon (`SHA256:...`), which axum 0.7 routes as a single path segment correctly. If it 404s, encode the fingerprint with `url::form_urlencoded` on the test side and decode on the server side — but try the literal first.

- [ ] **Step 5: Commit**

```bash
git add crates/dragoon-server/src/routes/admin.rs crates/dragoon-server/tests/admin_routes.rs
git commit -m "feat(server): /v1/admin/users pubkey add/list/revoke routes"
```

---

### Task 8: Audit route

**Files:**
- Modify: `crates/dragoon-server/src/routes/admin.rs`
- Modify: `crates/dragoon-server/tests/admin_routes.rs`

- [ ] **Step 1: Append the test**:

```rust
#[tokio::test]
async fn admin_audit_returns_recent_rows() {
    let me = bootstrap_logged_in_alice().await;
    // generate at least one admin event
    let body = serde_json::json!({});
    let (s, _) = signed_call(&me, "POST", "/v1/admin/workers/lab-w1/token", Some(&body)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = signed_call(&me, "GET", "/v1/admin/audit?n=5", None).await;
    assert_eq!(s, StatusCode::OK);
    let arr = v.as_array().unwrap();
    assert!(!arr.is_empty(), "audit must contain at least the issue event");
    let actions: Vec<&str> = arr
        .iter()
        .map(|r| r["action"].as_str().unwrap_or(""))
        .collect();
    assert!(actions.contains(&"admin.token.issue"));
}
```

- [ ] **Step 2: Run — expect FAIL**

```bash
cargo test -p dragoon-server --test admin_routes admin_audit_returns
```

Expected: 404.

- [ ] **Step 3: Add handler + route**. In `admin.rs`, add the import:

```rust
use axum::extract::Query;
```

Add the handler:

```rust
#[derive(Debug, Deserialize)]
struct AuditQuery {
    #[serde(default = "default_audit_n")]
    n: i64,
}
fn default_audit_n() -> i64 { 20 }

async fn audit_tail(
    State(state): State<AppState>,
    Extension(_sess): Extension<SignedSession>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<Value>>, StatusCode> {
    let n = q.n.clamp(1, 1000);
    let conn = state.conn.lock().unwrap();
    let rows = audit::tail(&conn, n).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                json!({
                    "ts": r.ts,
                    "actor": r.actor,
                    "action": r.action,
                    "target": r.target,
                    "key_fingerprint": r.key_fingerprint,
                    "metadata": r.metadata,
                })
            })
            .collect(),
    ))
}
```

Add the route in `router`:

```rust
        .route("/v1/admin/audit", get(audit_tail))
```

- [ ] **Step 4: Run — expect PASS**

```bash
cargo test -p dragoon-server --test admin_routes
```

Expected: every admin_* test green.

- [ ] **Step 5: Run the full server test suite**

```bash
cargo test -p dragoon-server
```

Expected: green.

- [ ] **Step 6: Commit**

```bash
git add crates/dragoon-server/src/routes/admin.rs crates/dragoon-server/tests/admin_routes.rs
git commit -m "feat(server): /v1/admin/audit tail route"
```

---

## Phase 3 — ctl client + CLI

### Task 9: Admin methods on `CtlClient`

**Files:**
- Modify: `crates/dragoon-ctl/src/client.rs`

These are thin wrappers over the existing `signed`/`signed_request` helper. No new auth path.

- [ ] **Step 1: Add the new methods** in `crates/dragoon-ctl/src/client.rs`. Find the existing `pub async fn ack_messages` method and append (still inside `impl CtlClient`, before the trailing `// ---` divider line):

```rust
    // -------- admin --------

    pub async fn admin_token_issue(&self, worker: &str) -> Result<Value> {
        self.signed(
            "POST",
            &format!("/v1/admin/workers/{worker}/token"),
            Some(&serde_json::json!({})),
        )
        .await
    }

    pub async fn admin_worker_revoke(&self, worker: &str) -> Result<Value> {
        self.signed(
            "DELETE",
            &format!("/v1/admin/workers/{worker}"),
            None::<&Value>,
        )
        .await
    }

    pub async fn admin_user_create(&self, username: &str, password: &str) -> Result<Value> {
        self.signed(
            "POST",
            "/v1/admin/users",
            Some(&serde_json::json!({"username": username, "password": password})),
        )
        .await
    }

    pub async fn admin_user_revoke(&self, username: &str) -> Result<Value> {
        self.signed(
            "DELETE",
            &format!("/v1/admin/users/{username}"),
            None::<&Value>,
        )
        .await
    }

    pub async fn admin_user_passwd(&self, username: &str, new_password: &str) -> Result<Value> {
        self.signed(
            "POST",
            &format!("/v1/admin/users/{username}/password"),
            Some(&serde_json::json!({"password": new_password})),
        )
        .await
    }

    pub async fn admin_pubkey_add(
        &self,
        username: &str,
        openssh_pubkey: &str,
        label: Option<&str>,
    ) -> Result<Value> {
        let mut body = serde_json::json!({"openssh_pubkey": openssh_pubkey});
        if let Some(l) = label {
            body["label"] = Value::String(l.to_string());
        }
        self.signed(
            "POST",
            &format!("/v1/admin/users/{username}/pubkeys"),
            Some(&body),
        )
        .await
    }

    pub async fn admin_pubkey_list(&self, username: &str) -> Result<Value> {
        self.signed(
            "GET",
            &format!("/v1/admin/users/{username}/pubkeys"),
            None::<&Value>,
        )
        .await
    }

    pub async fn admin_pubkey_revoke(&self, username: &str, fingerprint: &str) -> Result<Value> {
        self.signed(
            "DELETE",
            &format!("/v1/admin/users/{username}/pubkeys/{fingerprint}"),
            None::<&Value>,
        )
        .await
    }

    pub async fn admin_audit(&self, n: i64) -> Result<Value> {
        self.signed(
            "GET",
            &format!("/v1/admin/audit?n={n}"),
            None::<&Value>,
        )
        .await
    }
```

- [ ] **Step 2: Verify `cargo check`**

```bash
cargo check -p dragoon-ctl
```

Expected: no errors.

- [ ] **Step 3: Commit**

```bash
git add crates/dragoon-ctl/src/client.rs
git commit -m "feat(ctl): CtlClient admin methods (token/user/pubkey/audit)"
```

---

### Task 10: ctl `token` and `audit` subcommands

**Files:**
- Modify: `crates/dragoon-ctl/src/main.rs`

This task is wiring only — clap subcommand structs + handler match arms — but spans multiple call sites, so split into focused steps.

- [ ] **Step 1: Add the new variants** to the `Cmd` enum in `crates/dragoon-ctl/src/main.rs`. Find the closing `}` of `enum Cmd { ... }` (after `Destroy { ... }`) and insert before it:

```rust
    /// Manage worker register codes (admin).
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
    /// Tail the server audit log.
    Audit {
        #[arg(long, short = 'n', default_value_t = 20)]
        n: i64,
    },
```

Add two new enums next to `WorkerCmd` (currently the only nested enum):

```rust
#[derive(Subcommand, Debug)]
enum TokenCmd {
    /// Mint a one-shot register code for a worker.
    Issue { worker: String },
    /// Revoke a worker's bearer token.
    Revoke { worker: String },
}
```

- [ ] **Step 2: Add handler arms** to the big `match cli.command { ... }` block, somewhere after `Cmd::Destroy { .. }`. Append:

```rust
        Cmd::Token { cmd } => match cmd {
            TokenCmd::Issue { worker } => {
                let c = client_from_session()?;
                let v = c.admin_token_issue(&worker).await?;
                println!(
                    "register code (valid {} s): {}",
                    v["ttl_sec"].as_i64().unwrap_or(0),
                    v["register_code"].as_str().unwrap_or("")
                );
                Ok(())
            }
            TokenCmd::Revoke { worker } => {
                let c = client_from_session()?;
                let _ = c.admin_worker_revoke(&worker).await?;
                println!("revoked");
                Ok(())
            }
        },
        Cmd::Audit { n } => {
            let c = client_from_session()?;
            let v = c.admin_audit(n).await?;
            for ev in v.as_array().cloned().unwrap_or_default() {
                println!(
                    "{} {} {} {} fp={} {}",
                    ev["ts"].as_str().unwrap_or("-"),
                    ev["actor"].as_str().unwrap_or("-"),
                    ev["action"].as_str().unwrap_or("-"),
                    ev["target"].as_str().unwrap_or("-"),
                    ev["key_fingerprint"].as_str().unwrap_or("-"),
                    ev["metadata"],
                );
            }
            Ok(())
        }
```

- [ ] **Step 3: Build to confirm clap parses**

```bash
cargo build -p dragoon-ctl
target/debug/dragoon-ctl token --help
target/debug/dragoon-ctl audit --help
```

Expected: subcommand listings, no clap errors.

- [ ] **Step 4: Verify ctl can serialize the new requests.** No new test file — the server-side integration tests in Tasks 5–8 already exercise the full HTTP contract, and a ctl-side end-to-end test would re-test it. Just confirm the binary compiles, the help renders, and the new methods exist on `CtlClient`:

```bash
cargo build -p dragoon-ctl
target/debug/dragoon-ctl token issue --help
target/debug/dragoon-ctl audit --help
```

Expected: clap shows the issue/revoke/audit help. The full round-trip (login → admin call) gets a manual sanity check in the Final Verification §Step 4 at the end of this plan.

- [ ] **Step 5: Commit**

```bash
git add crates/dragoon-ctl/src/main.rs
git commit -m "feat(ctl): token issue/revoke + audit subcommands"
```

---

### Task 11: ctl `user` and `pubkey` subcommands

**Files:**
- Modify: `crates/dragoon-ctl/src/main.rs`

- [ ] **Step 1: Add subcommand variants** in `Cmd` (after the `Token` variant from Task 10):

```rust
    /// Manage users (admin).
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Manage user SSH pubkeys (admin).
    Pubkey {
        #[command(subcommand)]
        cmd: PubkeyCmd,
    },
```

Add the two enum definitions next to `WorkerCmd`/`TokenCmd`:

```rust
#[derive(Subcommand, Debug)]
enum UserCmd {
    /// Create a new user. Prints TOTP secret + 10 recovery codes.
    Create {
        name: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Revoke a user (soft delete).
    Revoke { name: String },
    /// Reset a user's password.
    Passwd { name: String },
}

#[derive(Subcommand, Debug)]
enum PubkeyCmd {
    /// Add an OpenSSH public key for a user.
    Add {
        user: String,
        #[arg(long)]
        pub_: PathBuf,
        #[arg(long)]
        label: Option<String>,
    },
    /// List a user's public keys.
    List { user: String },
    /// Revoke a public key by fingerprint.
    Revoke {
        user: String,
        #[arg(long)]
        fingerprint: String,
    },
}
```

- [ ] **Step 2: Add a helper for prompting passwords** near the top of `main.rs` (or at the bottom — placement doesn't matter as long as it's a module-level fn):

```rust
fn read_password_or_prompt(explicit: Option<String>) -> Result<String> {
    use std::io::Read;
    if let Some(p) = explicit {
        return Ok(p);
    }
    if !std::io::stdin().is_terminal() {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        return Ok(s.trim_end_matches(['\n', '\r']).to_string());
    }
    Ok(rpassword::prompt_password("Password: ")?)
}
```

Make sure `rpassword` is in `crates/dragoon-ctl/Cargo.toml` `[dependencies]` — add `rpassword = "7"` if missing (the server crate already uses it).

- [ ] **Step 3: Add handler arms** in the main `match`:

```rust
        Cmd::User { cmd } => match cmd {
            UserCmd::Create { name, password } => {
                let pw = read_password_or_prompt(password)?;
                let c = client_from_session()?;
                let v = c.admin_user_create(&name, &pw).await?;
                println!("User created: id={}", v["id"].as_i64().unwrap_or(0));
                println!("TOTP secret ({}):", v["totp_uri"].as_str().unwrap_or(""));
                println!("  {}", v["totp_secret"].as_str().unwrap_or(""));
                println!("Recovery codes (one-shot; store somewhere safe):");
                for code in v["recovery_codes"].as_array().cloned().unwrap_or_default() {
                    println!("  {}", code.as_str().unwrap_or(""));
                }
                Ok(())
            }
            UserCmd::Revoke { name } => {
                let c = client_from_session()?;
                let _ = c.admin_user_revoke(&name).await?;
                println!("revoked: {name}");
                Ok(())
            }
            UserCmd::Passwd { name } => {
                let pw = read_password_or_prompt(None)?;
                let c = client_from_session()?;
                let _ = c.admin_user_passwd(&name, &pw).await?;
                println!("password updated");
                Ok(())
            }
        },
        Cmd::Pubkey { cmd } => match cmd {
            PubkeyCmd::Add { user, pub_, label } => {
                let line = std::fs::read_to_string(&pub_)
                    .with_context(|| format!("read {}", pub_.display()))?;
                let line = line.trim().to_string();
                let c = client_from_session()?;
                let v = c.admin_pubkey_add(&user, &line, label.as_deref()).await?;
                println!("{}", v["fingerprint"].as_str().unwrap_or(""));
                Ok(())
            }
            PubkeyCmd::List { user } => {
                let c = client_from_session()?;
                let v = c.admin_pubkey_list(&user).await?;
                for k in v.as_array().cloned().unwrap_or_default() {
                    let suffix = if k["revoked"].as_bool().unwrap_or(false) { " (revoked)" } else { "" };
                    println!(
                        "{}  {}  {}{}",
                        k["fingerprint"].as_str().unwrap_or("-"),
                        k["alg"].as_str().unwrap_or("-"),
                        k["label"].as_str().unwrap_or(""),
                        suffix,
                    );
                }
                Ok(())
            }
            PubkeyCmd::Revoke { user, fingerprint } => {
                let c = client_from_session()?;
                let _ = c.admin_pubkey_revoke(&user, &fingerprint).await?;
                println!("revoked");
                Ok(())
            }
        },
```

- [ ] **Step 4: Build + smoke-test help**

```bash
cargo build -p dragoon-ctl
target/debug/dragoon-ctl user --help
target/debug/dragoon-ctl pubkey --help
target/debug/dragoon-ctl pubkey add --help
```

Expected: clap renders the new help.

- [ ] **Step 5: Run the full workspace tests**

```bash
cargo test --workspace
```

Expected: green. Any flake in `orphan_sweep_smoke` or `admin_smoke` should be obvious; address per the notes in those tasks.

- [ ] **Step 6: Commit**

```bash
git add crates/dragoon-ctl/src/main.rs crates/dragoon-ctl/Cargo.toml
git commit -m "feat(ctl): user create/revoke/passwd + pubkey add/list/revoke subcommands"
```

---

## Phase 4 — Documentation

### Task 12: Update `docs/cli.md`, `docs/deployment.md`, `docs/quickstart.md`

**Files:**
- Modify: `docs/cli.md`
- Modify: `docs/deployment.md`
- Modify: `docs/quickstart.md`

- [ ] **Step 1: Read each file to confirm structure before editing**

```bash
wc -l docs/cli.md docs/deployment.md docs/quickstart.md
```

- [ ] **Step 2: Add ctl admin reference to `docs/cli.md`**

Append after the existing `dragoon-ctl` section a new subsection:

```markdown
### `dragoon-ctl token issue|revoke <worker>`

Mint or revoke a one-shot register code (use this from your laptop —
no need to SSH to the server box). Requires an active session
(`dragoon-ctl login` first).

```bash
dragoon-ctl token issue lab-w1     # prints register code + TTL
dragoon-ctl token revoke lab-w1    # revokes the worker's bearer token
```

### `dragoon-ctl user create|revoke|passwd <name>`

Manage users over HTTP. `create` prints the TOTP secret and recovery
codes — these are sensitive; the route MUST run over HTTPS in
production (see deployment.md).

```bash
dragoon-ctl user create bob              # prompts for password
dragoon-ctl user passwd bob              # prompts for new password
dragoon-ctl user revoke bob
```

### `dragoon-ctl pubkey add|list|revoke <user>`

Manage SSH pubkeys for a user.

```bash
dragoon-ctl pubkey add bob --pub ~/.ssh/id_ed25519.pub --label laptop
dragoon-ctl pubkey list bob
dragoon-ctl pubkey revoke bob --fingerprint SHA256:...
```

### `dragoon-ctl audit [-n N]`

Tail the most recent audit-log entries (default 20).

```bash
dragoon-ctl audit -n 50
```

> **Note on `dragoon-server` admin commands:** the server-side
> `dragoon-server user|token|audit` commands continue to exist and are
> identical in behaviour. After bootstrap, prefer the ctl subcommands —
> they don't require shell access on the server.
```

- [ ] **Step 3: Add the TLS warning to `docs/deployment.md`**

Find the section that discusses TLS (search for "TLS" or "rustls"). Append a new subsection at the end of the security-related material:

```markdown
### Admin HTTP routes (`/v1/admin/*`)

`dragoon-ctl token`, `user`, `pubkey`, and `audit` all hit `/v1/admin/*`
on the server. Two of those routes carry secrets across the wire:

- `POST /v1/admin/users` returns the TOTP secret + 10 recovery codes.
- `POST /v1/admin/users/<name>/password` accepts a plaintext password.

These endpoints **MUST NOT** be reached over plaintext HTTP outside of
loopback. Production deployments are HTTPS already (see TLS section
above); make sure your reverse proxy is not bypassing TLS for these
paths and that the server's `public_url` is `https://...`.
```

- [ ] **Step 4: Update `docs/quickstart.md`**

Find the line that issues the worker register code via the server CLI:

```bash
CODE=$(dragoon-server token issue --worker lab-w1 --data-dir "$DATA/srv" | awk '{print $NF}')
```

Add a follow-up note after the demo section:

```markdown
### After bootstrap: prefer ctl

Once `alice` is logged in via `dragoon-ctl login`, you don't need to
SSH back to the server box to issue more register codes. From your
laptop:

```bash
dragoon-ctl token issue lab-w2
```

prints the same register code, no shell access required.
```

(Match the surrounding markdown style — these docs use plain code
blocks and ATX headings.)

- [ ] **Step 5: Spot-check the rendered docs**

```bash
grep -n "dragoon-ctl token issue" docs/
grep -n "v1/admin" docs/
```

Expected: matches in cli.md, deployment.md, quickstart.md as added above.

- [ ] **Step 6: Commit**

```bash
git add docs/cli.md docs/deployment.md docs/quickstart.md
git commit -m "docs: ctl admin reference + /v1/admin TLS note + quickstart pointer"
```

---

## Final verification

- [ ] **Step 1: Workspace test suite green**

```bash
cargo test --workspace
```

- [ ] **Step 2: Clippy clean**

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

- [ ] **Step 3: Full build of every binary**

```bash
cargo build --release --workspace
```

- [ ] **Step 4: Manual smoke test against a loopback server**

```bash
DATA=/tmp/dragoon-spec-smoke
rm -rf "$DATA" && mkdir -p "$DATA"
ssh-keygen -t ed25519 -f "$DATA/id" -N "" -q
cat > "$DATA/server.toml" <<EOF
[server]
data_dir = "$DATA/srv"
bind_host = "127.0.0.1"
bind_port = 8765
public_url = "http://127.0.0.1:8765"
[security]
worker_register_code_ttl_sec = 5
orphan_sweep_interval_sec    = 2
EOF

# bootstrap
echo hunter2 | target/release/dragoon-server user create --name alice --data-dir "$DATA/srv" 2>&1 | tee "$DATA/create.txt"
SECRET=$(grep -A1 'TOTP secret' "$DATA/create.txt" | tail -1 | tr -d ' ')
target/release/dragoon-server user pubkey add --user alice --pub "$DATA/id.pub" --data-dir "$DATA/srv"

target/release/dragoon-server run --config "$DATA/server.toml" &
SERVER=$!
sleep 1

# log in via ctl + issue a code that we DON'T claim (orphan)
TOTP=$(oathtool --base32 --totp "$SECRET")
printf 'hunter2\n%s\n' "$TOTP" | target/release/dragoon-ctl login \
    --server http://127.0.0.1:8765 --username alice --ssh-key "$DATA/id"
target/release/dragoon-ctl token issue ghost-worker

# wait for TTL + sweep
sleep 8
target/release/dragoon-ctl audit -n 5    # expect a worker.orphan_sweep entry

kill $SERVER
```

Expected: the audit tail shows `worker.orphan_sweep` with `count: 1`
and `deleted: ["ghost-worker"]`.

- [ ] **Step 5: Commit any final cleanups, push branch, open PR**

```bash
git push -u origin <branch-name>
gh pr create --title "feat: orphan worker sweep + ctl-side admin surface" --body "..."
```

---

## Self-review checklist (run before declaring done)

- [ ] Every spec section in §3–§8 maps to at least one task above.
- [ ] No "TBD" / "TODO" / "fill in" / "see above" stubs in any task body.
- [ ] All audited actions in spec §4.3 are emitted by some handler in Tasks 5–8 — `admin.token.issue`, `admin.token.revoke`, `admin.user.create`, `admin.user.revoke`, `admin.user.passwd`, `admin.pubkey.add`, `admin.pubkey.revoke`, `worker.orphan_sweep`. Verify by `grep "admin\." crates/dragoon-server/src/routes/admin.rs`.
- [ ] All ctl subcommands in spec §5 are wired in Tasks 10–11.
- [ ] Tests cover: orphan predicate, lazy sweep, background sweep, every admin route happy path, at least one failure mode (401, 422, 404, 409).
- [ ] The plan is committable in 12 logical commits matching the task structure.
