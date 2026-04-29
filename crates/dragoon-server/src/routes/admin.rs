//! `/v1/admin/*` routes — admin operations callable from any
//! authenticated session. Mirrors the `dragoon-server` admin CLI
//! verbs, so an operator can run them from `dragoon-ctl`.
//!
//! Mounted behind `signed_request` middleware in `app::create_app`.

use axum::{middleware, Router};

use crate::app::{signed_request, AppState};

/// Admin-route validation: usernames + worker names must match this.
/// Kept conservative on purpose — the existing schema places no limit
/// other than UNIQUE, but the CLI/ctl UX is much nicer with a fixed shape.
pub fn is_valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn router(state: AppState) -> Router {
    Router::new()
        // routes filled in by Tasks 5–8
        .layer(middleware::from_fn_with_state(state.clone(), signed_request))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_validation() {
        assert!(is_valid_name("alice"));
        assert!(is_valid_name("lab-w1"));
        assert!(is_valid_name("foo.bar_baz-3"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name(&"a".repeat(65)));
        assert!(!is_valid_name("has space"));
        assert!(!is_valid_name("slash/in"));
        assert!(!is_valid_name("emoji😅"));
    }
}
