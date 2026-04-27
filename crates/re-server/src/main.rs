//! `re-server` — public-relay server for remote-executor.

fn main() {
    println!(
        "re-server v{} (DB + repos in progress; HTTP routes land in phase 6)",
        env!("CARGO_PKG_VERSION")
    );
    println!("schema version target: v{}", re_server::db::SCHEMA_VERSION);
}
