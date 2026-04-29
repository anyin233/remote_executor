//! `/v1/admin/*` routes — admin operations callable from any
//! authenticated session. Mirrors the `dragoon-server` admin CLI
//! verbs, so an operator can run them from `dragoon-ctl`.
//!
//! Mounted behind `signed_request` middleware in `app::create_app`.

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
        .route("/v1/admin/workers/:name/token", post(token_issue))
        .route("/v1/admin/workers/:name", delete(worker_revoke))
        .route("/v1/admin/users", post(user_create))
        .route("/v1/admin/users/:name", delete(user_revoke))
        .route("/v1/admin/users/:name/password", post(user_passwd))
        .layer(middleware::from_fn_with_state(state.clone(), signed_request))
        .with_state(state)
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
