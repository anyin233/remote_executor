//! SSH wire format primitives (RFC 4251 §5).
//!
//! Mirrors `signing.ssh_string` / `signing.read_ssh_string` /
//! `signing._read_ssh_mpint` in the Python implementation.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("ssh string: short header (have {0} bytes, need 4)")]
    ShortHeader(usize),
    #[error("ssh string: truncated (need {needed} bytes, have {have})")]
    Truncated { needed: usize, have: usize },
}

/// Encode a length-prefixed SSH string: ``uint32 BE length`` followed by raw bytes.
pub fn ssh_string(b: &[u8]) -> Vec<u8> {
    let len = u32::try_from(b.len()).expect("ssh_string: payload longer than u32::MAX");
    let mut out = Vec::with_capacity(4 + b.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(b);
    out
}

/// Decode one SSH string from the front of `buf`; return `(value, rest)`.
pub fn read_ssh_string(buf: &[u8]) -> Result<(&[u8], &[u8]), WireError> {
    if buf.len() < 4 {
        return Err(WireError::ShortHeader(buf.len()));
    }
    let n = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
    let need = 4_usize.checked_add(n).ok_or(WireError::Truncated {
        needed: usize::MAX,
        have: buf.len(),
    })?;
    if buf.len() < need {
        return Err(WireError::Truncated {
            needed: need,
            have: buf.len(),
        });
    }
    Ok((&buf[4..need], &buf[need..]))
}

/// Decode an SSH mpint (length-prefixed two's-complement big-endian integer)
/// as raw big-endian unsigned bytes (sign-extension stripped).
///
/// Used by RSA pubkey blob parsing where `e` and `n` arrive as mpints.
pub fn read_ssh_mpint(buf: &[u8]) -> Result<(Vec<u8>, &[u8]), WireError> {
    let (raw, rest) = read_ssh_string(buf)?;
    // SSH mpints prepend a leading 0x00 if the high bit of the value would
    // otherwise be set (so the two's-complement is unambiguous). Strip it
    // when present so callers can treat the result as a plain BE unsigned.
    let stripped = if !raw.is_empty() && raw[0] == 0 && raw.len() > 1 {
        &raw[1..]
    } else {
        raw
    };
    Ok((stripped.to_vec(), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_string_round_trip_basic() {
        for sample in [&b""[..], b"a", b"ssh-ed25519", b"\x00\x01\x02"] {
            let buf = ssh_string(sample);
            let (out, rest) = read_ssh_string(&buf).unwrap();
            assert_eq!(out, sample);
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn read_ssh_string_partial_two_strings() {
        let mut buf = ssh_string(b"alg");
        buf.extend(ssh_string(b"sig"));
        let (a, rest) = read_ssh_string(&buf).unwrap();
        let (b, rest2) = read_ssh_string(rest).unwrap();
        assert_eq!(a, b"alg");
        assert_eq!(b, b"sig");
        assert!(rest2.is_empty());
    }

    #[test]
    fn read_ssh_string_short_header() {
        assert_eq!(
            read_ssh_string(b"\x00\x00\x00"),
            Err(WireError::ShortHeader(3))
        );
        assert_eq!(read_ssh_string(b""), Err(WireError::ShortHeader(0)));
    }

    #[test]
    fn read_ssh_string_truncated_payload() {
        // length header says 16 but only 5 bytes follow
        let buf = b"\x00\x00\x00\x10short";
        assert_eq!(
            read_ssh_string(buf),
            Err(WireError::Truncated {
                needed: 20,
                have: 9
            })
        );
    }

    #[test]
    fn read_mpint_strips_leading_zero() {
        // mpint of value 0x80 is encoded as 0x00 0x80 (two bytes, high-bit guard)
        let buf = ssh_string(&[0x00, 0x80]);
        let (val, rest) = read_ssh_mpint(&buf).unwrap();
        assert_eq!(val, vec![0x80]);
        assert!(rest.is_empty());
    }

    #[test]
    fn read_mpint_zero() {
        let buf = ssh_string(&[]);
        let (val, _) = read_ssh_mpint(&buf).unwrap();
        assert!(val.is_empty());
    }
}
