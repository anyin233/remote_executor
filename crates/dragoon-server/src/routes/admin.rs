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
use serde_json::{json, Value};

use crate::{
    app::{signed_request, username_for, AppState, SignedSession},
    audit, workers_repo,
};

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
