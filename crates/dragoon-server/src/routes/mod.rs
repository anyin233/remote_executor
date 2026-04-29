//! HTTP route modules. Each one exposes `pub fn router(state) -> Router`.

pub mod admin;
pub mod auth;
pub mod messages;
pub mod tasks;
pub mod worker_api;
pub mod workers;
