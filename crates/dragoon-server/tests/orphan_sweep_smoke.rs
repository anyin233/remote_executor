//! Confirm the background sweeper actually runs and deletes orphan rows.

use std::time::Duration;

use dragoon_server::{app::build_state_in_memory, settings::Settings, workers_repo};

#[tokio::test]
async fn background_sweep_deletes_expired_orphan() {
    let mut settings = Settings::for_test(std::path::PathBuf::from("/tmp/re-sweep-smoke"));
    settings.orphan_sweep_interval_sec = 1;
    let state = build_state_in_memory(settings).unwrap();

    {
        let conn = state.conn.lock().unwrap();
        workers_repo::create_or_replace_register_code(&conn, "ghost", -1).unwrap();
    }

    // Run the sweep loop for 2.5s — it should fire at least once.
    let conn = state.conn.clone();
    let interval = state.settings.orphan_sweep_interval_sec;
    let task =
        tokio::spawn(async move { dragoon_server::run_orphan_sweep_loop(conn, interval).await });
    // Sleep long enough that two ticks have a chance to fire (interval=1s,
    // first tick is skipped). Generous margin for CI under load.
    tokio::time::sleep(Duration::from_millis(4_000)).await;
    task.abort();

    let conn = state.conn.lock().unwrap();
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM workers WHERE name='ghost'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(n, 0, "background sweep should have removed the orphan");
}
