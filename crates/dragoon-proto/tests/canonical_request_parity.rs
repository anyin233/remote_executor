//! Byte-for-byte parity test: every case in
//! `fixtures/canonical_request/cases.json` (produced by the Python
//! reference impl) must round-trip through Rust to the same canonical
//! bytes. Phase 1's gating fixture.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;

use dragoon_proto::canonical::canonical_string;

#[derive(Debug, Deserialize)]
struct Case {
    label: String,
    method: String,
    path: String,
    ts: i64,
    nonce: String,
    body_b64: String,
    body_sha256_hex: String,
    expected_canonical_b64: String,
}

#[derive(Debug, Deserialize)]
struct Bundle {
    cases: Vec<Case>,
}

fn fixtures_path() -> std::path::PathBuf {
    // CARGO_MANIFEST_DIR points at crates/dragoon-proto when this test is built.
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop(); // crates
    p.pop(); // workspace root
    p.push("fixtures/canonical_request/cases.json");
    p
}

#[test]
fn canonical_request_fixtures_match_python_byte_for_byte() {
    let raw = std::fs::read_to_string(fixtures_path()).expect(
        "fixtures/canonical_request/cases.json missing — run python/scripts/dump_fixtures.py",
    );
    let bundle: Bundle = serde_json::from_str(&raw).expect("malformed cases.json");
    assert!(!bundle.cases.is_empty(), "fixture bundle is empty");

    for case in &bundle.cases {
        let body = STANDARD.decode(&case.body_b64).expect("bad body_b64");
        // sanity check: the recorded sha256 hex matches what we'd hash here.
        // (catches accidental fixture corruption rather than canonical bugs.)
        if !body.is_empty() {
            use sha2::{Digest, Sha256};
            let our_hex = format!("{:x}", Sha256::digest(&body));
            assert_eq!(
                our_hex, case.body_sha256_hex,
                "fixture {}: body_sha256_hex doesn't match Python hash",
                case.label
            );
        }

        let actual = canonical_string(&case.method, &case.path, case.ts, &case.nonce, &body);
        let expected = STANDARD
            .decode(&case.expected_canonical_b64)
            .expect("bad expected_canonical_b64");
        assert_eq!(
            actual,
            expected,
            "case {}: canonical bytes differ\nrust:   {}\npython: {}",
            case.label,
            String::from_utf8_lossy(&actual),
            String::from_utf8_lossy(&expected),
        );
    }
}
