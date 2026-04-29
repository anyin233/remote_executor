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
