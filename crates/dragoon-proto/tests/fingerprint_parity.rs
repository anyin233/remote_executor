//! Fingerprint parity test against `fixtures/fingerprints/cases.json`.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;

use dragoon_proto::pubkey::fingerprint_pubkey_blob;

#[derive(Debug, Deserialize)]
struct Case {
    label: String,
    blob_b64: String,
    expected_fingerprint: String,
}

#[derive(Debug, Deserialize)]
struct Bundle {
    cases: Vec<Case>,
}

fn fixtures_path() -> std::path::PathBuf {
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p.push("fixtures/fingerprints/cases.json");
    p
}

#[test]
fn fingerprint_fixtures_match_python() {
    let raw = std::fs::read_to_string(fixtures_path())
        .expect("fixtures/fingerprints/cases.json missing — run python/scripts/dump_fixtures.py");
    let bundle: Bundle = serde_json::from_str(&raw).expect("malformed cases.json");
    assert!(!bundle.cases.is_empty());

    for case in &bundle.cases {
        let blob = STANDARD.decode(&case.blob_b64).expect("bad blob_b64");
        let actual = fingerprint_pubkey_blob(&blob);
        assert_eq!(actual, case.expected_fingerprint, "case {}", case.label);
    }
}
