//! Integration tests for /v1/admin/* against the real axum app.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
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
    assert!(v["totp_uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));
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
    let row = dragoon_server::users_repo::get_user(&conn, "bob")
        .unwrap()
        .unwrap();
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
    let row = dragoon_server::users_repo::get_user(&conn, "bob")
        .unwrap()
        .unwrap();
    assert!(dragoon_server::auth::verify_password(
        "new",
        &row.password_hash
    ));
    assert!(!dragoon_server::auth::verify_password(
        "old",
        &row.password_hash
    ));
}

#[tokio::test]
async fn admin_pubkey_add_then_list_then_revoke() {
    use base64::Engine;
    use dragoon_proto::task_sig::ed25519_public_blob;
    use ed25519_dalek::SigningKey;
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
    use base64::Engine;
    use dragoon_proto::task_sig::ed25519_public_blob;
    use ed25519_dalek::SigningKey;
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

#[tokio::test]
async fn admin_audit_returns_recent_rows() {
    let me = bootstrap_logged_in_alice().await;
    let body = serde_json::json!({});
    let (s, _) = signed_call(&me, "POST", "/v1/admin/workers/lab-w1/token", Some(&body)).await;
    assert_eq!(s, StatusCode::OK);

    let (s, v) = signed_call(&me, "GET", "/v1/admin/audit?n=1", None).await;
    assert_eq!(s, StatusCode::OK);
    let rows = v.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0]["ts"].as_str().is_some());
    assert_eq!(rows[0]["actor"].as_str(), Some("alice"));
    assert_eq!(rows[0]["action"].as_str(), Some("admin.token.issue"));
    assert_eq!(rows[0]["target"].as_str(), Some("lab-w1"));
    assert!(rows[0]["key_fingerprint"].as_str().is_some());
    assert!(rows[0]["metadata"].is_object());
}
