//! Cross-language signature compatibility: every fixture signature
//! produced by Python's `cryptography` ed25519 implementation must
//! verify with our `verify_ssh_wire_signature`.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;

use dragoon_proto::pubkey::fingerprint_pubkey_blob;
use dragoon_proto::verify::verify_ssh_wire_signature;

#[derive(Debug, Deserialize)]
struct Case {
    label: String,
    pubkey_blob_b64: String,
    fingerprint: String,
    message_b64: String,
    signature_wire_b64: String,
}

#[derive(Debug, Deserialize)]
struct Bundle {
    cases: Vec<Case>,
}

fn fixtures_path() -> std::path::PathBuf {
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p.push("fixtures/signatures/cases.json");
    p
}

#[test]
fn rust_verifies_python_produced_signatures() {
    let raw = std::fs::read_to_string(fixtures_path())
        .expect("fixtures/signatures/cases.json missing — run python/scripts/dump_fixtures.py");
    let bundle: Bundle = serde_json::from_str(&raw).expect("malformed cases.json");
    assert!(!bundle.cases.is_empty());

    for case in &bundle.cases {
        let pubkey = STANDARD.decode(&case.pubkey_blob_b64).unwrap();
        let message = STANDARD.decode(&case.message_b64).unwrap();
        let sig = STANDARD.decode(&case.signature_wire_b64).unwrap();

        // Sanity check: fingerprints agree.
        assert_eq!(
            fingerprint_pubkey_blob(&pubkey),
            case.fingerprint,
            "case {}: fingerprint mismatch",
            case.label
        );

        verify_ssh_wire_signature(&pubkey, &sig, &message)
            .unwrap_or_else(|e| panic!("case {}: verify failed: {e}", case.label));
    }
}
