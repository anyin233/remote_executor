//! `/v1/admin/*` routes — admin operations callable from any
//! authenticated session. Mirrors the `dragoon-server` admin CLI
//! verbs, so an operator can run them from `dragoon-ctl`.
//!
//! Mounted behind `signed_request` middleware in `app::create_app`.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    middleware,
    routing::{delete, get, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

use dragoon_proto::pubkey::parse_pubkey_blob;

use crate::{
    app::{signed_request, username_for, AppState, SignedSession},
    audit, users_repo, workers_repo,
};

/// Detect SQLite UNIQUE-constraint violations travelling through an anyhow chain.
///
/// SQLite extended error codes:
/// - 2067 = `SQLITE_CONSTRAINT_UNIQUE`
/// - 1555 = `SQLITE_CONSTRAINT_PRIMARYKEY`
fn is_unique_violation(e: &anyhow::Error) -> bool {
    e.chain()
        .filter_map(|c| c.downcast_ref::<rusqlite::Error>())
        .any(|re| matches!(re, rusqlite::Error::SqliteFailure(f, _) if f.extended_code == 2067 || f.extended_code == 1555))
}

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
        .route("/v1/admin/audit", get(audit_tail))
        .route("/v1/admin/workers/:name/token", post(token_issue))
        .route("/v1/admin/workers/:name", delete(worker_revoke))
        .route("/v1/admin/users", post(user_create))
        .route("/v1/admin/users/:name", delete(user_revoke))
        .route("/v1/admin/users/:name/password", post(user_passwd))
        .route(
            "/v1/admin/users/:name/pubkeys",
            get(pubkey_list).post(pubkey_add),
        )
        .route(
            "/v1/admin/users/:name/pubkeys/*fingerprint",
            delete(pubkey_revoke),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            signed_request,
        ))
        .with_state(state)
}

/// Query parameters for `GET /v1/admin/audit`.
#[derive(Debug, Deserialize)]
struct AuditTailQuery {
    n: Option<i64>,
}

/// Return recent audit rows in reverse-chronological order.
async fn audit_tail(
    State(state): State<AppState>,
    Query(query): Query<AuditTailQuery>,
    Extension(_sess): Extension<SignedSession>,
) -> Result<Json<Vec<audit::AuditRow>>, StatusCode> {
    let n = query.n.unwrap_or(20).clamp(1, 1000);
    let conn = state.conn.lock().unwrap();
    let rows = audit::tail(&conn, n).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(rows))
}

/// Issue (or rotate) a one-shot register code for the named worker.
///
/// Returns the plaintext code, expiry timestamp, and configured TTL.
/// Accepts an empty `{}` body — the `Json<Value>` extractor avoids
/// defining a throwaway struct just to parse nothing.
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
    let expires_at = chrono::Utc::now() + chrono::Duration::seconds(ttl);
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

/// Revoke a worker: null out the token hash and stamp `revoked_at`.
///
/// Idempotent for already-revoked workers — the UPDATE is a no-op but
/// the handler still returns `{"revoked": true}` for consistent CLI output.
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

/// Request body for `POST /v1/admin/users`.
#[derive(Debug, Deserialize)]
struct UserCreateBody {
    username: String,
    password: String,
}

/// Request body for `POST /v1/admin/users/:name/password`.
#[derive(Debug, Deserialize)]
struct PasswordBody {
    password: String,
}

/// Create a new user account.
///
/// Returns the new user's id, TOTP secret, TOTP URI, and 10 plain recovery codes.
/// Responds with 409 if the username is already taken.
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

/// Revoke (soft-delete) a user by name.
///
/// Sets `revoked_at` to the current timestamp. Idempotent for already-revoked users.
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

/// Reset a user's password to a new argon2 hash.
///
/// Returns 404 if the user does not exist (even if revoked, `get_user` returns Some).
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

/// Request body for `POST /v1/admin/users/:name/pubkeys`.
#[derive(Debug, Deserialize)]
struct PubkeyAddBody {
    openssh_pubkey: String,
    #[serde(default)]
    label: Option<String>,
}

/// Add a public key to a user account.
///
/// Parses the OpenSSH wire-format blob, validates it via `parse_pubkey_blob`,
/// and stores it. Returns the computed `SHA256:` fingerprint on success.
/// Responds with 404 if the named user does not exist.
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

/// List all public keys for a user account.
///
/// Returns each key's fingerprint, algorithm, label, added-at timestamp,
/// and a boolean `revoked` field. Does not expose the raw blob.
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
    let rows =
        users_repo::list_pubkeys(&conn, user.id).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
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

/// Revoke a single public key identified by its fingerprint.
///
/// Returns `{"revoked": true}` on success.
/// Responds with 404 if no matching key is found for this user.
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
