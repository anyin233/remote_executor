//! Integration tests for /v1/admin/* against the real axum app.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

use dragoon_server::app::create_app;
use dragoon_testkit::{bootstrap_logged_in_alice, signed_call};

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
