use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub name: String,
    pub server_url: String,
    pub workdir: PathBuf,
    pub state_file: PathBuf,
    pub poll_interval_sec: f64,
    pub log_flush_sec: f64,
    pub log_flush_bytes: usize,
    pub sigterm_grace_sec: f64,
    pub verify_tls: bool,
}
