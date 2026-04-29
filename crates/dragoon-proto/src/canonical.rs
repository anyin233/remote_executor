//! Canonical request string used for ctl→server signature verification.
//!
//! Format (design §7.2):
//!
//! ```text
//! RE-V1\n
//! <METHOD>\n
//! <PATH+QUERY>\n
//! <UNIX-TIMESTAMP>\n
//! <NONCE>\n
//! <BODY-SHA256-HEX or 64 zeros>\n
//! ```
//!
//! Empty bodies use 64 zeros instead of `sha256("")` by explicit design —
//! both ends agree on the convention so it doesn't change security.

use sha2::{Digest, Sha256};

use crate::constants::CANONICAL_VERSION;

/// Build the canonical request bytes that a ctl signs and the server verifies.
pub fn canonical_string(
    method: &str,
    path: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash = if body.is_empty() {
        "0".repeat(64)
    } else {
        format!("{:x}", Sha256::digest(body))
    };
    let mut out = Vec::with_capacity(
        CANONICAL_VERSION.len() + method.len() + path.len() + nonce.len() + 64 + 32,
    );
    out.extend_from_slice(CANONICAL_VERSION.as_bytes());
    out.push(b'\n');
    for byte in method.as_bytes() {
        out.push(byte.to_ascii_uppercase());
    }
    out.push(b'\n');
    out.extend_from_slice(path.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(timestamp.to_string().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(nonce.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(body_hash.as_bytes());
    out.push(b'\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_body_uses_64_zeros() {
        let out = canonical_string("GET", "/v1/workers", 1_700_000_000, "abc", b"");
        let s = std::str::from_utf8(&out).unwrap();
        let lines: Vec<&str> = s.split('\n').collect();
        assert_eq!(lines[0], "RE-V1");
        assert_eq!(lines[1], "GET");
        assert_eq!(lines[2], "/v1/workers");
        assert_eq!(lines[3], "1700000000");
        assert_eq!(lines[4], "abc");
        assert_eq!(lines[5], "0".repeat(64));
        assert!(s.ends_with('\n'));
    }

    #[test]
    fn method_uppercased() {
        let out = canonical_string("post", "/p", 1, "n", b"");
        assert!(out.windows(6).any(|w| w == b"\nPOST\n"));
    }

    #[test]
    fn path_with_query_preserved() {
        let out = canonical_string("GET", "/v1/tasks/x/log?since_seq=5", 1, "n", b"");
        assert!(
            std::str::from_utf8(&out)
                .unwrap()
                .contains("/v1/tasks/x/log?since_seq=5"),
            "path with query should be preserved verbatim"
        );
    }

    #[test]
    fn body_hash_is_sha256_lowercase_hex() {
        let body = b"{\"hello\":\"world\"}";
        let out = canonical_string("POST", "/v1/tasks", 1_700_000_000, "n1", body);
        let s = std::str::from_utf8(&out).unwrap();
        let expected = format!("{:x}", Sha256::digest(body));
        assert!(
            s.contains(&expected),
            "expected sha256 hex {expected} to appear in canonical bytes:\n{s}"
        );
    }

    #[test]
    fn timestamp_is_decimal_no_padding() {
        let out = canonical_string("GET", "/p", 1_700_000_000_000, "n", b"");
        assert!(std::str::from_utf8(&out)
            .unwrap()
            .contains("\n1700000000000\n"));
    }
}
