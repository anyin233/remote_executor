//! `__RE_PWD__` marker parsing + state.json persistence.
//!
//! Operates on raw bytes — Linux paths can be arbitrary non-UTF-8.

use std::path::Path;

use anyhow::Result;
use serde_json::Value;

use dragoon_proto::constants::PWD_MARKER_PREFIX;

/// Extract a trailing `__RE_PWD__:<path>\n` marker from `stdout`.
/// Returns the captured path (or `None`) and the bytes with the marker
/// stripped off (whitespace-only trailing data after the marker is dropped).
pub fn extract_pwd_marker(stdout: &[u8]) -> (Option<String>, Vec<u8>) {
    // Trim trailing whitespace
    let mut end = stdout.len();
    while end > 0 && stdout[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end == 0 {
        return (None, stdout.to_vec());
    }
    let trimmed = &stdout[..end];
    // find the position of the last newline; the marker line lives after it.
    let nl = trimmed.iter().rposition(|&b| b == b'\n');
    let last_line = match nl {
        Some(i) => &trimmed[i + 1..],
        None => trimmed,
    };
    let prefix = PWD_MARKER_PREFIX.as_bytes();
    if !last_line.starts_with(prefix) {
        return (None, stdout.to_vec());
    }
    // capture path after prefix
    let path_bytes = &last_line[prefix.len()..];
    let pwd = String::from_utf8_lossy(path_bytes).to_string();
    let stripped = match nl {
        Some(i) => trimmed[..=i].to_vec(),
        None => Vec::new(),
    };
    (Some(pwd), stripped)
}

/// Wrap a user payload so the wrapping bash prints the pwd marker after
/// running. `cd` in the user's payload persists because we evaluate the
/// payload INLINE in the wrapper shell rather than in a `(...)` subshell.
pub fn wrap_payload_command(payload: &str, pwd: &str) -> String {
    let quoted_pwd = bash_single_quote(pwd);
    let marker = PWD_MARKER_PREFIX;
    format!(
        "cd {quoted_pwd} || exit 1\n{payload}\nrc=$?\nprintf '\\n{marker}%s\\n' \"$(pwd)\"\nexit $rc\n"
    )
}

fn bash_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn load_state(path: &Path) -> Value {
    if !path.exists() {
        return Value::Object(serde_json::Map::new());
    }
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_else(|_| Value::Object(Default::default())),
        Err(_) => Value::Object(Default::default()),
    }
}

pub fn save_state(path: &Path, state: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    serde_json::to_writer_pretty(&mut tmp, state)?;
    tmp.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_marker_at_end() {
        let (pwd, stripped) = extract_pwd_marker(b"hello world\n__RE_PWD__:/home/me/exp1\n");
        assert_eq!(pwd.as_deref(), Some("/home/me/exp1"));
        assert_eq!(stripped, b"hello world\n");
    }

    #[test]
    fn no_marker_returns_none() {
        let (pwd, stripped) = extract_pwd_marker(b"hello\n");
        assert!(pwd.is_none());
        assert_eq!(stripped, b"hello\n");
    }

    #[test]
    fn marker_with_trailing_whitespace() {
        let (pwd, stripped) = extract_pwd_marker(b"x\n__RE_PWD__:/a/b\n   \n");
        assert_eq!(pwd.as_deref(), Some("/a/b"));
        assert!(!stripped.windows(11).any(|w| w == b"__RE_PWD__:"));
    }

    #[test]
    fn wrap_payload_includes_marker_and_cd() {
        let w = wrap_payload_command("ls", "/tmp");
        assert!(w.contains("cd '/tmp'"));
        assert!(w.contains("__RE_PWD__:"));
        assert!(w.contains("ls"));
    }

    #[test]
    fn wrap_payload_quotes_path_with_quote() {
        let w = wrap_payload_command("ls", "/tmp/it's");
        assert!(w.contains("__RE_PWD__:"));
    }
}
