//! Integration tests for the /v1/auth/* routes against the real axum app.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use dragoon_proto::{constants, task_sig::ed25519_public_blob, wire::ssh_string};
use dragoon_server::{
    app::{build_state_in_memory, create_app, AppState},
    settings::Settings,
    users_repo,
};

fn alice_with_pubkey() -> (AppState, String, String, SigningKey, String, Vec<u8>) {
    let settings = Settings::for_test(std::path::PathBuf::from("/tmp/re-test"));
    let state = build_state_in_memory(settings).unwrap();

    let (totp_secret, password);
    let user_id;
    let pub_blob;
    let fingerprint;
    let signing;
    {
        let conn = state.conn.lock().unwrap();
        let (uid, secret, _codes) = users_repo::create_user(&conn, "alice", "hunter2").unwrap();
        user_id = uid;
        signing = SigningKey::from_bytes(&[42u8; 32]);
        pub_blob = ed25519_public_blob(&signing);
        fingerprint = users_repo::add_pubkey(&conn, uid, &pub_blob, Some("test")).unwrap();
        totp_secret = secret;
        password = "hunter2".to_string();
    }
    let _ = user_id;
    (state, password, totp_secret, signing, fingerprint, pub_blob)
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

#[tokio::test]
async fn challenge_returns_string() {
    let (state, _, _, _, _, _) = alice_with_pubkey();
    let app = create_app(state);
    let resp = app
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
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert!(v.get("challenge").is_some());
}

#[tokio::test]
async fn login_happy_then_signed_logout() {
    let (state, password, totp_secret, signing, fingerprint, _pub_blob) = alice_with_pubkey();
    let app = create_app(state.clone());

    // 1) get challenge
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
    let challenge_v: Value = serde_json::from_slice(&body).unwrap();
    let challenge = challenge_v["challenge"].as_str().unwrap();

    // 2) sign challenge with our key
    let raw = signing.sign(challenge.as_bytes()).to_bytes();
    let mut wire = ssh_string(b"ssh-ed25519");
    wire.extend(ssh_string(&raw));
    let sig_b64 = B64.encode(&wire);

    // 3) POST /v1/auth/login
    let body_json = serde_json::json!({
        "username": "alice",
        "password": password,
        "totp_code": current_totp(&totp_secret),
        "challenge": challenge,
        "challenge_signature_b64": sig_b64,
        "key_fingerprint": fingerprint,
    });
    let body = serde_json::to_vec(&body_json).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "login should succeed");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap();
    let session_token = v["session_token"].as_str().unwrap();

    // 4) signed logout: produce canonical bytes for POST /v1/auth/logout
    //    with body `{}` (the request itself has body=`{}` per ctl helper).
    let logout_body = b"{}";
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce_bytes);
    let canonical = dragoon_proto::canonical::canonical_string(
        "POST",
        "/v1/auth/logout",
        ts,
        &nonce,
        logout_body,
    );
    let raw_sig = signing.sign(&canonical).to_bytes();
    let mut sig_wire = ssh_string(b"ssh-ed25519");
    sig_wire.extend(ssh_string(&raw_sig));
    let sig_b64 = B64.encode(&sig_wire);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/logout")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {session_token}"))
                .header(constants::HDR_TIMESTAMP, ts.to_string())
                .header(constants::HDR_NONCE, &nonce)
                .header(constants::HDR_KEY_FP, &fingerprint)
                .header(constants::HDR_SIG, sig_b64)
                .body(Body::from(logout_body.as_ref()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "signed logout should succeed"
    );

    // sanity: silence unused
    let _ = Sha256::digest(b"x");
}

#[tokio::test]
async fn login_with_wrong_password_returns_401() {
    let (state, _, totp_secret, signing, fingerprint, _) = alice_with_pubkey();
    let app = create_app(state);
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
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let challenge_v: Value = serde_json::from_slice(&body).unwrap();
    let challenge = challenge_v["challenge"].as_str().unwrap();
    let raw = signing.sign(challenge.as_bytes()).to_bytes();
    let mut wire = ssh_string(b"ssh-ed25519");
    wire.extend(ssh_string(&raw));
    let sig_b64 = B64.encode(&wire);

    let body_json = serde_json::json!({
        "username": "alice",
        "password": "WRONG",
        "totp_code": current_totp(&totp_secret),
        "challenge": challenge,
        "challenge_signature_b64": sig_b64,
        "key_fingerprint": fingerprint,
    });
    let body = serde_json::to_vec(&body_json).unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
