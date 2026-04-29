//! Build & deploy orchestrator. Run via `cargo xtask <subcommand>`.

use std::path::PathBuf;
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "xtask",
    version,
    about = "remote-executor build/deploy orchestrator"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Verify cross-compile prerequisites for the requested triple.
    Doctor {
        #[arg(long)]
        triple: Option<String>,
    },
    /// Build dragoon-worker for every supported triple into ./dist.
    ReleaseAllTriples,
    /// Detect the remote host's arch over SSH, build dragoon-worker for it,
    /// scp the binary and run --version.
    DeployWorker {
        /// Target host in `user@host` form.
        #[arg(long)]
        host: String,
        /// Override the auto-detected triple.
        #[arg(long)]
        triple: Option<String>,
        /// Where to install the binary on the remote host.
        #[arg(long, default_value = "/usr/local/bin/dragoon-worker")]
        install_path: String,
        /// Use sudo when installing.
        #[arg(long)]
        sudo: bool,
    },
    /// Just print the triple `xtask` would pick for `host`.
    DetectTriple {
        #[arg(long)]
        host: String,
    },
}

const SUPPORTED_TRIPLES: &[&str] = &[
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "armv7-unknown-linux-musleabihf",
];

fn workspace_root() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p
}

fn run(cmd: &mut Command) -> Result<()> {
    let label = format!("{cmd:?}");
    let status = cmd.status().with_context(|| format!("spawn {label}"))?;
    if !status.success() {
        bail!("{label} exited with {status}");
    }
    Ok(())
}

fn run_capture(cmd: &mut Command) -> Result<String> {
    let output = cmd.output()?;
    if !output.status.success() {
        bail!(
            "{:?} failed: {}",
            cmd,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn detect_triple(host: &str) -> Result<String> {
    let raw = run_capture(Command::new("ssh").arg(host).arg("uname -sm"))?;
    let mut parts = raw.split_whitespace();
    let kernel = parts.next().unwrap_or_default();
    let arch = parts.next().unwrap_or_default();
    map_triple(kernel, arch)
}

fn map_triple(kernel: &str, arch: &str) -> Result<String> {
    Ok(match (kernel, arch) {
        ("Linux", "x86_64") => "x86_64-unknown-linux-musl".into(),
        ("Linux", "aarch64") => "aarch64-unknown-linux-musl".into(),
        ("Linux", "armv7l") => "armv7-unknown-linux-musleabihf".into(),
        ("Darwin", "x86_64") => "x86_64-apple-darwin".into(),
        ("Darwin", "arm64") => "aarch64-apple-darwin".into(),
        _ => bail!("unsupported (kernel={kernel}, arch={arch})"),
    })
}

fn doctor(triple: &str) -> Result<()> {
    println!("checking toolchain for {triple}…");
    let installed = run_capture(Command::new("rustup").args(["target", "list", "--installed"]))?;
    if installed.lines().any(|l| l == triple) {
        println!("  rustup target {triple} ✓");
    } else {
        println!("  rustup target {triple} is missing — running rustup target add");
        run(Command::new("rustup").args(["target", "add", triple]))?;
    }
    let linker = match triple {
        "x86_64-unknown-linux-musl" => Some("musl-gcc"),
        "aarch64-unknown-linux-musl" => Some("aarch64-linux-musl-gcc"),
        "armv7-unknown-linux-musleabihf" => Some("armv7-linux-musleabihf-gcc"),
        _ => None,
    };
    if let Some(lk) = linker {
        let found = which::which(lk).is_ok();
        if found {
            println!("  linker {lk} ✓");
        } else {
            println!("  linker {lk} NOT FOUND on PATH");
            println!("  fallback: install `cross` (cargo install cross) and re-run.");
        }
    }
    Ok(())
}

fn build_worker(triple: &str) -> Result<PathBuf> {
    doctor(triple)?;
    let root = workspace_root();
    let installed = run_capture(Command::new("rustup").args(["target", "list", "--installed"]))?;
    let have_target = installed.lines().any(|l| l == triple);
    if !have_target {
        run(Command::new("rustup").args(["target", "add", triple]))?;
    }
    println!("building dragoon-worker for {triple}…");
    run(Command::new("cargo").current_dir(&root).args([
        "build",
        "--release",
        "-p",
        "dragoon-worker",
        "--target",
        triple,
    ]))?;
    let bin = root
        .join("target")
        .join(triple)
        .join("release")
        .join("dragoon-worker");
    if !bin.exists() {
        bail!("expected binary at {} after cargo build", bin.display());
    }
    Ok(bin)
}

fn release_all() -> Result<()> {
    let root = workspace_root();
    let dist = root.join("dist");
    std::fs::create_dir_all(&dist)?;
    for triple in SUPPORTED_TRIPLES {
        let bin = build_worker(triple)?;
        let dest = dist.join(format!("dragoon-worker-{triple}"));
        std::fs::copy(&bin, &dest)?;
        println!("  -> {}", dest.display());
    }
    Ok(())
}

fn deploy_worker(
    host: &str,
    triple_override: Option<String>,
    install_path: &str,
    sudo: bool,
) -> Result<()> {
    let triple = match triple_override {
        Some(t) => t,
        None => detect_triple(host)?,
    };
    println!("target triple: {triple}");
    let bin = build_worker(&triple)?;
    let staging = format!("/tmp/dragoon-worker.new.{}", std::process::id());
    println!("scp -> {host}:{staging}");
    run(Command::new("scp")
        .arg(&bin)
        .arg(format!("{host}:{staging}")))?;
    let install_cmd = if sudo {
        format!("sudo install -m 0755 {staging} {install_path}")
    } else {
        format!("install -m 0755 {staging} {install_path}")
    };
    println!("ssh install -> {install_path}");
    run(Command::new("ssh")
        .arg(host)
        .arg(format!("{install_cmd} && {install_path} --version")))?;
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Cmd::Doctor { triple } => {
            let triples: Vec<String> = match triple {
                Some(t) => vec![t],
                None => SUPPORTED_TRIPLES.iter().map(|s| (*s).to_string()).collect(),
            };
            for t in triples {
                doctor(&t).unwrap_or_else(|e| eprintln!("  doctor({t}): {e}"));
                println!();
            }
            Ok(())
        }
        Cmd::ReleaseAllTriples => release_all(),
        Cmd::DeployWorker {
            host,
            triple,
            install_path,
            sudo,
        } => deploy_worker(&host, triple, &install_path, sudo),
        Cmd::DetectTriple { host } => {
            let t = detect_triple(&host)?;
            println!("{t}");
            Ok(())
        }
    }
}

// Provide the `which` lookup ourselves so xtask doesn't need a heavy dep.
mod which {
    use std::path::PathBuf;
    pub fn which(prog: &str) -> Result<PathBuf, ()> {
        let path = std::env::var_os("PATH").ok_or(())?;
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(prog);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        Err(())
    }
}
