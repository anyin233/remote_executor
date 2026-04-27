//! Phase-2 gating fixture: every `canonical_task` case from
//! `fixtures/canonical_task/cases.json` must produce byte-identical
//! output in Rust (via `canonical_task_bytes`) compared to what the
//! Python reference implementation (`json.dumps(sort_keys=True,
//! separators=(",",":"))`) emitted at fixture-generation time.
//!
//! Loads the Python-emitted Task JSON, parses it through serde into
//! `dragoon_proto::models::Task`, then asserts byte-equality.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;

use dragoon_proto::models::Task;
use dragoon_proto::task_sig::canonical_task_bytes;

#[derive(Debug, Deserialize)]
struct Case {
    label: String,
    task_json: serde_json::Value,
    expected_canonical_b64: String,
}

#[derive(Debug, Deserialize)]
struct Bundle {
    cases: Vec<Case>,
}

fn fixtures_path() -> std::path::PathBuf {
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p.push("fixtures/canonical_task/cases.json");
    p
}

#[test]
fn canonical_task_fixtures_match_python_byte_for_byte() {
    let raw = std::fs::read_to_string(fixtures_path())
        .expect("fixtures/canonical_task/cases.json missing — run python/scripts/dump_fixtures.py");
    let bundle: Bundle = serde_json::from_str(&raw).expect("malformed cases.json");
    assert!(bundle.cases.len() >= 10, "expected >=10 fixture cases");

    for case in &bundle.cases {
        // Round-trip the Python-emitted JSON through serde: the Rust Task
        // type must accept exactly what Python's pydantic Task emits.
        let task: Task = serde_json::from_value(case.task_json.clone())
            .unwrap_or_else(|e| panic!("case {}: serde parse failed: {e}", case.label));

        let actual = canonical_task_bytes(&task);
        let expected = STANDARD
            .decode(&case.expected_canonical_b64)
            .expect("bad expected_canonical_b64");

        assert!(
            actual == expected,
            "case {}: canonical task bytes differ\nrust:   {}\npython: {}",
            case.label,
            String::from_utf8_lossy(&actual),
            String::from_utf8_lossy(&expected),
        );
    }
}
