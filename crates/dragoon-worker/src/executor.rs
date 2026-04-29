//! Subprocess execution with stream capture and SIGTERM/SIGKILL on cancel.
//!
//! - Spawns `bash -c <wrapped_payload>` in its own process group via
//!   `nix::unistd::setsid()` in a `Command::pre_exec` closure.
//! - Threaded readers drain stdout/stderr into shared bytearrays.
//! - `request_cancel(grace)` sends SIGTERM to the PG immediately and
//!   schedules SIGKILL after `grace`. The cached pgid is captured
//!   *before* the leader can be reaped so SIGKILL still works.

use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use nix::sys::signal::{killpg, Signal};
use nix::unistd::{setsid, Pid};

pub struct TaskExecutor {
    payload: String,
    proc: Option<Child>,
    pgid: Option<i32>,
    stdout: Arc<Mutex<Vec<u8>>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    stdout_drained: usize,
    stderr_drained: usize,
    readers: Vec<thread::JoinHandle<()>>,
    cancelled: AtomicBool,
    kill_thread: Option<thread::JoinHandle<()>>,
}

impl TaskExecutor {
    pub fn new(wrapped_payload: impl Into<String>) -> Self {
        Self {
            payload: wrapped_payload.into(),
            proc: None,
            pgid: None,
            stdout: Arc::new(Mutex::new(Vec::new())),
            stderr: Arc::new(Mutex::new(Vec::new())),
            stdout_drained: 0,
            stderr_drained: 0,
            readers: Vec::new(),
            cancelled: AtomicBool::new(false),
            kill_thread: None,
        }
    }

    pub fn start(&mut self) -> Result<()> {
        let mut cmd = Command::new("bash");
        cmd.arg("-c")
            .arg(&self.payload)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: `pre_exec` runs the closure between fork() and exec(),
        // when only async-signal-safe APIs are valid. setsid() is one.
        #[allow(unsafe_code)]
        unsafe {
            cmd.pre_exec(|| {
                setsid().map_err(std::io::Error::other)?;
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        self.pgid = Some(child.id() as i32);

        // Spawn reader threads
        if let Some(stdout) = child.stdout.take() {
            let buf = Arc::clone(&self.stdout);
            self.readers
                .push(thread::spawn(move || drain(stdout, &buf)));
        }
        if let Some(stderr) = child.stderr.take() {
            let buf = Arc::clone(&self.stderr);
            self.readers
                .push(thread::spawn(move || drain(stderr, &buf)));
        }
        self.proc = Some(child);
        Ok(())
    }

    pub fn is_running(&mut self) -> bool {
        let Some(p) = self.proc.as_mut() else {
            return false;
        };
        matches!(p.try_wait(), Ok(None))
    }

    pub fn drain_log(&mut self, stream: dragoon_proto::models::LogStream) -> Vec<u8> {
        let (buf, drained) = match stream {
            dragoon_proto::models::LogStream::Stdout => {
                (Arc::clone(&self.stdout), &mut self.stdout_drained)
            }
            dragoon_proto::models::LogStream::Stderr => {
                (Arc::clone(&self.stderr), &mut self.stderr_drained)
            }
        };
        let guard = buf.lock().unwrap();
        let new_total = guard.len();
        let chunk = guard[*drained..].to_vec();
        *drained = new_total;
        chunk
    }

    pub fn stdout_total(&self) -> Vec<u8> {
        self.stdout.lock().unwrap().clone()
    }

    pub fn stderr_total(&self) -> Vec<u8> {
        self.stderr.lock().unwrap().clone()
    }

    pub fn request_cancel(&mut self, grace: Duration) {
        if self.cancelled.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(pgid) = self.pgid else { return };
        let _ = killpg(Pid::from_raw(pgid), Signal::SIGTERM);
        let pg = pgid;
        let kill = thread::spawn(move || {
            thread::sleep(grace);
            let _ = killpg(Pid::from_raw(pg), Signal::SIGKILL);
        });
        self.kill_thread = Some(kill);
    }

    /// Wait for the process to exit. Returns the exit code (negative on signal).
    /// `timeout` bounds reader join too; if exceeded returns Err with a
    /// "wait timed out" message.
    pub fn wait(&mut self, timeout: Duration) -> Result<i32> {
        let deadline = Instant::now() + timeout;
        let proc = self
            .proc
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("not started"))?;

        loop {
            if let Some(status) = proc.try_wait()? {
                let code = status.code().unwrap_or(-1);
                // best-effort drain readers within the remaining budget
                let remaining = deadline.saturating_duration_since(Instant::now());
                let started = Instant::now();
                while !self.readers.is_empty() && started.elapsed() < remaining {
                    let mut still: Vec<thread::JoinHandle<()>> = Vec::new();
                    for r in self.readers.drain(..) {
                        if r.is_finished() {
                            let _ = r.join();
                        } else {
                            still.push(r);
                        }
                    }
                    self.readers = still;
                    if self.readers.is_empty() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                if let Some(t) = self.kill_thread.take() {
                    let _ = t.join();
                }
                return Ok(code);
            }
            if Instant::now() >= deadline {
                anyhow::bail!("wait timed out");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn drain<R: std::io::Read>(mut r: R, buf: &Arc<Mutex<Vec<u8>>>) {
    let mut tmp = [0u8; 4096];
    loop {
        match r.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.lock().unwrap().extend_from_slice(&tmp[..n]),
        }
    }
}

impl Drop for TaskExecutor {
    fn drop(&mut self) {
        if self.is_running() {
            self.request_cancel(Duration::from_millis(100));
            let _ = self.wait(Duration::from_secs(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pwd_state;

    #[test]
    fn run_echo_exits_zero() {
        let dir = tempfile::tempdir().unwrap();
        let payload = pwd_state::wrap_payload_command("echo hello", dir.path().to_str().unwrap());
        let mut ex = TaskExecutor::new(payload);
        ex.start().unwrap();
        let code = ex.wait(Duration::from_secs(10)).unwrap();
        assert_eq!(code, 0);
        let out = ex.stdout_total();
        assert!(out.windows(5).any(|w| w == b"hello"));
        let (pwd, _) = pwd_state::extract_pwd_marker(&out);
        assert_eq!(pwd.as_deref(), Some(dir.path().to_str().unwrap()));
    }

    #[test]
    fn cancel_sigterm_kills_quickly() {
        let dir = tempfile::tempdir().unwrap();
        let payload = pwd_state::wrap_payload_command("sleep 30", dir.path().to_str().unwrap());
        let mut ex = TaskExecutor::new(payload);
        ex.start().unwrap();
        thread::sleep(Duration::from_millis(50));
        ex.request_cancel(Duration::from_secs(2));
        let code = ex.wait(Duration::from_secs(5)).unwrap();
        assert_ne!(code, 0);
    }

    #[test]
    fn cancel_sigkill_when_term_ignored() {
        let dir = tempfile::tempdir().unwrap();
        // bash trap '' TERM in the inline payload — sleep is a child of the
        // wrapper bash, both ignore SIGTERM.
        let payload =
            pwd_state::wrap_payload_command("trap '' TERM; sleep 30", dir.path().to_str().unwrap());
        let mut ex = TaskExecutor::new(payload);
        ex.start().unwrap();
        thread::sleep(Duration::from_millis(50));
        let t0 = Instant::now();
        ex.request_cancel(Duration::from_millis(500));
        let code = ex.wait(Duration::from_secs(5)).unwrap();
        let elapsed = t0.elapsed();
        assert_ne!(code, 0);
        assert!(elapsed < Duration::from_secs(4), "got elapsed {elapsed:?}");
    }
}
