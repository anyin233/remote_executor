//! `dragoon-server` — public-relay server for remote-executor.

pub mod app;
pub mod audit;
pub mod auth;
pub mod db;
pub mod messages_repo;
pub mod routes;
pub mod server_keys;
pub mod settings;
pub mod storage;
pub mod tasks_repo;
pub mod users_repo;
pub mod workers_repo;

use std::sync::{Arc, Mutex};

use rusqlite::Connection;

/// Background loop that calls [`workers_repo::purge_expired_orphans`]
/// every `interval_sec` seconds. Emits one audit row per non-empty
/// sweep. Returns when cancelled (i.e. when the spawned task is
/// dropped); polite shutdown is handled by the runtime.
///
/// `interval_sec == 0` returns immediately (sweep disabled).
pub async fn run_orphan_sweep_loop(
    conn: Arc<Mutex<Connection>>,
    interval_sec: i64,
) {
    if interval_sec <= 0 {
        return;
    }
    let dur = std::time::Duration::from_secs(interval_sec as u64);
    let mut ticker = tokio::time::interval(dur);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // skip the immediate tick — the lazy sweep on `token issue` already
    // covers the moment a code is rotated; the timer is for idle servers.
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let deleted = {
            let c = conn.lock().unwrap();
            match workers_repo::purge_expired_orphans(&c) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "orphan_sweep: purge_expired_orphans failed, skipping audit this tick");
                    Vec::new()
                }
            }
        };
        if deleted.is_empty() {
            continue;
        }
        let c = conn.lock().unwrap();
        // Audit-log write failure is non-fatal — the sweep itself succeeded;
        // a future operator who needs the deletion record can still see it
        // in tracing logs.
        let _ = audit::log(
            &c,
            Some("system"),
            "worker.orphan_sweep",
            None,
            None,
            &serde_json::json!({
                "deleted": deleted,
                "count": deleted.len(),
                "trigger": "background",
            }),
        );
    }
}
