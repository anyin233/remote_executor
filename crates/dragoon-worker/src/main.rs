//! `dragoon-worker` — execution agent for remote-executor.

use std::path::PathBuf;

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use clap::{Parser, Subcommand};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};

use dragoon_proto::task_sig::ed25519_public_blob;
use dragoon_worker::{client::WorkerClient, config::WorkerConfig, runner::WorkerRunner};

#[derive(Parser, Debug)]
#[command(name = "dragoon-worker", version, about = "remote-executor worker")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Register this worker with the server (one-shot).
    Init {
        #[arg(long)]
        server: String,
        #[arg(long)]
        code: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        workdir: PathBuf,
        #[arg(long)]
        state_file: Option<PathBuf>,
        #[arg(long)]
        no_verify_tls: bool,
    },
    /// Run the main poll/execute loop.
    Run {
        #[arg(long)]
        name: String,
        #[arg(long)]
        state_file: Option<PathBuf>,
        #[arg(long)]
        workdir: Option<PathBuf>,
        #[arg(long)]
        server: Option<String>,
        #[arg(long, default_value_t = 3.0)]
        poll_interval: f64,
        #[arg(long)]
        no_verify_tls: bool,
    },
    /// Print the state.json contents.
    Status {
        #[arg(long)]
        name: String,
        #[arg(long)]
        state_file: Option<PathBuf>,
    },
}

fn default_state_path(name: &str) -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home)
        .join(".local")
        .join("state")
        .join("remote-executor")
        .join(format!("{name}.json"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    match cli.command {
        Cmd::Init {
            server,
            code,
            name,
            workdir,
            state_file,
            no_verify_tls,
        } => init(server, code, name, workdir, state_file, no_verify_tls).await,
        Cmd::Run {
            name,
            state_file,
            workdir,
            server,
            poll_interval,
            no_verify_tls,
        } => {
            run(
                name,
                state_file,
                workdir,
                server,
                poll_interval,
                no_verify_tls,
            )
            .await
        }
        Cmd::Status { name, state_file } => status(name, state_file),
    }
}

async fn init(
    server: String,
    code: String,
    name: String,
    workdir: PathBuf,
    state_file: Option<PathBuf>,
    no_verify_tls: bool,
) -> Result<()> {
    let state_file = state_file.unwrap_or_else(|| default_state_path(&name));
    if let Some(p) = state_file.parent() {
        std::fs::create_dir_all(p)?;
    }

    // generate per-installation client keypair
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let sk = SigningKey::from_bytes(&seed);
    let priv_pem = sk
        .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("pkcs8 pem: {e}"))?;
    let client_pub_blob = ed25519_public_blob(&sk);
    let client_pub_b64 = B64.encode(&client_pub_blob);

    let client = WorkerClient::new(&server, !no_verify_tls)?;
    let resp = client
        .init(&name, &code, Some(client_pub_b64.clone()))
        .await?;

    let state = json!({
        "name": name,
        "server_url": server,
        "workdir": workdir.to_string_lossy(),
        "worker_token": resp.worker_token,
        "worker_id": resp.worker_id,
        "client_priv_pem": priv_pem.to_string(),
        "client_pubkey_b64": client_pub_b64,
        "server_pubkey_b64": resp.server_pubkey_b64,
        "server_key_fingerprint": resp.server_key_fingerprint,
    });
    dragoon_worker::pwd_state::save_state(&state_file, &state)?;
    println!("registered as worker {name} (id={})", resp.worker_id);
    println!(
        "server task-signing fingerprint: {}",
        resp.server_key_fingerprint
    );
    println!("state: {}", state_file.display());
    Ok(())
}

async fn run(
    name: String,
    state_file: Option<PathBuf>,
    workdir: Option<PathBuf>,
    server: Option<String>,
    poll_interval: f64,
    no_verify_tls: bool,
) -> Result<()> {
    let state_file = state_file.unwrap_or_else(|| default_state_path(&name));
    if !state_file.exists() {
        anyhow::bail!(
            "no state for worker {name} at {}; run 'worker init' first",
            state_file.display()
        );
    }
    let state: Value = serde_json::from_str(
        &std::fs::read_to_string(&state_file)
            .with_context(|| format!("read {}", state_file.display()))?,
    )?;
    let server_url = server.unwrap_or_else(|| {
        state
            .get("server_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    });
    let workdir = workdir.unwrap_or_else(|| {
        PathBuf::from(
            state
                .get("workdir")
                .and_then(Value::as_str)
                .unwrap_or("/tmp"),
        )
    });
    std::fs::create_dir_all(&workdir)?;
    let token = state
        .get("worker_token")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("state.json missing worker_token"))?
        .to_string();

    let cfg = WorkerConfig {
        name: name.clone(),
        server_url: server_url.clone(),
        workdir,
        state_file,
        poll_interval_sec: poll_interval,
        log_flush_sec: 2.0,
        log_flush_bytes: 65_536,
        sigterm_grace_sec: 10.0,
        verify_tls: !no_verify_tls,
    };
    let mut http = WorkerClient::new(&server_url, !no_verify_tls)?;
    http.set_token(token);
    let mut runner = WorkerRunner::new(cfg, http);
    println!("worker {name} starting against {server_url}");
    runner.run_forever().await
}

fn status(name: String, state_file: Option<PathBuf>) -> Result<()> {
    let state_file = state_file.unwrap_or_else(|| default_state_path(&name));
    if !state_file.exists() {
        anyhow::bail!("not initialised: {}", state_file.display());
    }
    println!("{}", std::fs::read_to_string(&state_file)?);
    Ok(())
}
