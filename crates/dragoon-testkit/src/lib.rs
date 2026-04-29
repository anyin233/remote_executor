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

/// Send a signed request as `me` against an in-memory `create_app(state)`
/// and return `(status, body_json)`. Empty body is encoded as `{}` and
/// no `Content-Type` header is sent. JSON parse failure -> `Value::Null`.
pub async fn signed_call(
    me: &LoggedInAlice,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> (axum::http::StatusCode, serde_json::Value) {
    use axum::body::Body;
    use axum::http::{header, Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let app = dragoon_server::app::create_app(me.state.clone());
    let (headers, body_bytes) = signed_headers(me, method, path, body);
    let mut req = Request::builder().method(method).uri(path);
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
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, v)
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
