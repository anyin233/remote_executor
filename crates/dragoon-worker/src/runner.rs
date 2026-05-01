//! Worker main loop: poll, sign-verify, execute, stream logs, collect, finish.

use std::time::{Duration, Instant};

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::Value;

use dragoon_proto::{
    models::{Artifact, LogStream, SelfDestructPayload, SignedTask, Task, TaskKind, WorkerStatus},
    task_sig::verify_task,
};

use crate::{
    client::WorkerClient, collector, config::WorkerConfig, executor::TaskExecutor, pwd_state,
    self_destruct,
};

pub struct WorkerRunner {
    pub config: WorkerConfig,
    pub client: WorkerClient,
    server_pubkey_blob: Option<Vec<u8>>,
}

impl WorkerRunner {
    pub fn new(config: WorkerConfig, client: WorkerClient) -> Self {
        Self {
            config,
            client,
            server_pubkey_blob: None,
        }
    }

    pub fn load_state(&self) -> Value {
        pwd_state::load_state(&self.config.state_file)
    }

    pub fn save_state(&self, s: &Value) -> Result<()> {
        pwd_state::save_state(&self.config.state_file, s)
    }

    fn server_pubkey(&mut self) -> Result<Vec<u8>> {
        if let Some(b) = &self.server_pubkey_blob {
            return Ok(b.clone());
        }
        let state = self.load_state();
        let b64 = state
            .get("server_pubkey_b64")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("no server pubkey on file; re-run worker init"))?;
        let blob = B64.decode(b64.as_bytes())?;
        self.server_pubkey_blob = Some(blob.clone());
        Ok(blob)
    }

    pub async fn run_forever(&mut self) -> Result<()> {
        loop {
            if let Err(e) = self.tick().await {
                tracing::warn!("worker tick failed: {e}");
            }
            tokio::time::sleep(Duration::from_secs_f64(self.config.poll_interval_sec)).await;
        }
    }

    pub async fn tick(&mut self) -> Result<()> {
        let resp = self.client.poll(WorkerStatus::Idle, None).await?;
        let Some(signed) = resp.task else {
            return Ok(());
        };

        // Verify task signature + addressed-to-us check before any subprocess spawn
        if let Err(e) = self.verify_signed_task(&signed) {
            tracing::error!("rejecting task {}: {e}", signed.task.task_id);
            let _ = self
                .client
                .finish(
                    &signed.task.task_id,
                    None,
                    None,
                    vec![],
                    Some(format!("bad_task_signature: {e}")),
                )
                .await;
            return Ok(());
        }

        // Strict-monotonic seq enforcement
        if let Err(e) = self.enforce_seq(&signed.task) {
            tracing::error!("rejecting task {}: {e}", signed.task.task_id);
            let _ = self
                .client
                .finish(
                    &signed.task.task_id,
                    None,
                    None,
                    vec![],
                    Some(format!("bad_task_signature: {e}")),
                )
                .await;
            return Ok(());
        }

        self.execute_task(signed.task).await
    }

    fn verify_signed_task(&mut self, signed: &SignedTask) -> Result<()> {
        if signed.task.worker_name != self.config.name {
            anyhow::bail!(
                "task addressed to {:?}, not {:?}",
                signed.task.worker_name,
                self.config.name
            );
        }
        let pub_blob = self.server_pubkey()?;
        verify_task(&signed.task, &signed.signature_b64, &pub_blob)?;
        Ok(())
    }

    fn enforce_seq(&self, task: &Task) -> Result<()> {
        let state = self.load_state();
        let last = state
            .get("last_task_seq")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if task.worker_seq <= last {
            anyhow::bail!(
                "out-of-order worker_seq: got {}, last_seen {last}",
                task.worker_seq
            );
        }
        Ok(())
    }

    fn commit_seq(&self, task: &Task) -> Result<()> {
        let mut state = self.load_state();
        if let Some(obj) = state.as_object_mut() {
            obj.insert(
                "last_task_seq".into(),
                Value::Number(task.worker_seq.into()),
            );
        }
        self.save_state(&state)
    }

    async fn execute_task(&mut self, task: Task) -> Result<()> {
        // Commit seq cursor before exec so a duplicate replay is rejected.
        self.commit_seq(&task)?;

        // self-destruct: report finish first (so the user sees COMPLETED),
        // then delete files in best-effort order, then exit the process.
        if matches!(task.kind, TaskKind::SelfDestruct) {
            return self.run_self_destruct(task).await;
        }

        // fetch tasks: collect-only, no shell.
        if matches!(task.kind, TaskKind::Fetch) {
            return self.run_fetch(task).await;
        }

        let state = self.load_state();
        let pwd = state
            .get("pwd")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| self.config.workdir.to_string_lossy().to_string());

        let wrapped = pwd_state::wrap_payload_command(&task.payload, &pwd);
        let mut ex = TaskExecutor::new(wrapped);
        ex.start()?;

        // poll loop
        let mut stdout_seq: u64 = 0;
        let mut stderr_seq: u64 = 0;
        let mut last_flush = Instant::now();
        let mut cancel_requested = false;
        let mut timed_out = false;
        let timeout_at = task
            .limits
            .timeout_sec
            .map(|s| Instant::now() + Duration::from_secs(s));

        while ex.is_running() {
            // flush logs every log_flush_sec
            if last_flush.elapsed() >= Duration::from_secs_f64(self.config.log_flush_sec) {
                let chunk = ex.drain_log(LogStream::Stdout);
                if !chunk.is_empty() {
                    let _ = self
                        .client
                        .log(&task.task_id, stdout_seq, LogStream::Stdout, &chunk)
                        .await;
                    stdout_seq += chunk.len() as u64;
                }
                let chunk = ex.drain_log(LogStream::Stderr);
                if !chunk.is_empty() {
                    let _ = self
                        .client
                        .log(&task.task_id, stderr_seq, LogStream::Stderr, &chunk)
                        .await;
                    stderr_seq += chunk.len() as u64;
                }
                last_flush = Instant::now();
            }

            // check for cancel via poll
            if !cancel_requested {
                if let Ok(resp) = self
                    .client
                    .poll(WorkerStatus::Busy, Some(&task.task_id))
                    .await
                {
                    if resp.cancel_task_id.as_deref() == Some(task.task_id.as_str()) {
                        ex.request_cancel(Duration::from_secs_f64(self.config.sigterm_grace_sec));
                        cancel_requested = true;
                    }
                }
            }

            if let Some(deadline) = timeout_at {
                if !timed_out && Instant::now() >= deadline {
                    ex.request_cancel(Duration::from_secs_f64(self.config.sigterm_grace_sec));
                    cancel_requested = true;
                    timed_out = true;
                }
            }

            tokio::time::sleep(Duration::from_secs_f64(self.config.poll_interval_sec)).await;
        }

        let exit_code = ex
            .wait(Duration::from_secs_f64(
                2.0 + self.config.sigterm_grace_sec + 5.0,
            ))
            .ok();

        // final stdout pull + pwd marker extraction
        let total_stdout = ex.stdout_total();
        let total_stderr = ex.stderr_total();
        let (new_pwd, stripped_stdout) = pwd_state::extract_pwd_marker(&total_stdout);

        let residual_stdout = stripped_stdout.get(stdout_seq as usize..).unwrap_or(&[]);
        if !residual_stdout.is_empty() {
            let _ = self
                .client
                .log(
                    &task.task_id,
                    stdout_seq,
                    LogStream::Stdout,
                    residual_stdout,
                )
                .await;
        }
        let residual_stderr = total_stderr.get(stderr_seq as usize..).unwrap_or(&[]);
        if !residual_stderr.is_empty() {
            let _ = self
                .client
                .log(
                    &task.task_id,
                    stderr_seq,
                    LogStream::Stderr,
                    residual_stderr,
                )
                .await;
        }

        if let Some(p) = new_pwd.clone() {
            let mut state = self.load_state();
            if let Some(obj) = state.as_object_mut() {
                obj.insert("pwd".into(), Value::String(p));
            }
            self.save_state(&state)?;
        }

        // collect artifacts (only on natural exit)
        let mut artifacts: Vec<Artifact> = Vec::new();
        let mut error: Option<String> = None;
        if !cancel_requested && !timed_out {
            match collector::collect(&self.config.workdir, &task.collect, &task.limits) {
                Ok(items) => {
                    for it in items {
                        let data = std::fs::read(&it.abs_path)?;
                        if let Err(e) = self
                            .client
                            .upload_blob(&task.task_id, &it.rel_path, data, &it.sha256)
                            .await
                        {
                            error = Some(format!("upload_blob failed: {e}"));
                            break;
                        }
                        artifacts.push(Artifact {
                            path: it.rel_path,
                            size: it.size,
                            sha256: it.sha256,
                        });
                    }
                }
                Err(e) => {
                    error = Some(format!("collect quota exceeded: {e}"));
                    artifacts.clear();
                }
            }
        } else if timed_out {
            error = Some("timeout".into());
        } else {
            error = Some("cancelled".into());
        }

        self.client
            .finish(&task.task_id, exit_code, new_pwd, artifacts, error)
            .await
    }

    /// Handle a [`TaskKind::SelfDestruct`] task. Report `finish` to the
    /// server first so the user sees `COMPLETED`, then perform the
    /// best-effort filesystem deletion, then exit the process. Errors
    /// from individual deletions are summarised in the `final_pwd`
    /// field of the (already-sent) finish; we don't try to amend the
    /// server record after the fact since the state file (and thus the
    /// auth token) may already be gone.
    async fn run_self_destruct(&mut self, task: Task) -> Result<()> {
        let flags = match SelfDestructPayload::parse(&task.payload) {
            Ok(p) => p,
            Err(e) => {
                let _ = self
                    .client
                    .finish(
                        &task.task_id,
                        Some(1),
                        None,
                        vec![],
                        Some(format!("self_destruct: bad payload: {e}")),
                    )
                    .await;
                return Ok(());
            }
        };

        // Send the success record up-front. Once we start deleting
        // files we may lose the ability to talk to the server.
        let _ = self
            .client
            .finish(
                &task.task_id,
                Some(0),
                Some(format!(
                    "self_destruct planned: workdir={} state={} binary={}",
                    flags.delete_workdir, flags.delete_state, flags.delete_binary
                )),
                vec![],
                None,
            )
            .await;

        let plan = self_destruct::DestructPlan {
            flags,
            workdir: self.config.workdir.clone(),
            state_file: self.config.state_file.clone(),
            binary: std::env::current_exe().ok(),
        };
        let report = self_destruct::perform(&plan);
        if report.any_failed() {
            tracing::error!("self-destruct partial failure: {}", report.summary());
        } else {
            tracing::info!("self-destruct: {}", report.summary());
        }

        // Hard exit — we've reported COMPLETED to the server, the
        // state file is gone (or stale), and any further polling would
        // either error out or be a security regression.
        std::process::exit(0);
    }

    async fn run_fetch(&mut self, task: Task) -> Result<()> {
        let root = match &task.fetch_path {
            Some(p) => std::path::PathBuf::from(p),
            None => self.config.workdir.clone(),
        };
        let mut artifacts: Vec<Artifact> = Vec::new();
        let mut error: Option<String> = None;
        match collector::collect(&root, &task.collect, &task.limits) {
            Ok(items) => {
                for it in items {
                    let data = std::fs::read(&it.abs_path)?;
                    if let Err(e) = self
                        .client
                        .upload_blob(&task.task_id, &it.rel_path, data, &it.sha256)
                        .await
                    {
                        error = Some(format!("upload_blob failed: {e}"));
                        break;
                    }
                    artifacts.push(Artifact {
                        path: it.rel_path,
                        size: it.size,
                        sha256: it.sha256,
                    });
                }
            }
            Err(e) => {
                error = Some(format!("collect quota exceeded: {e}"));
            }
        }
        self.client
            .finish(
                &task.task_id,
                if error.is_none() { Some(0) } else { Some(1) },
                None,
                artifacts,
                error,
            )
            .await
    }
}
