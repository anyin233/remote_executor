//! HTTP client wrapping reqwest for the worker side of the protocol.

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use reqwest::multipart;
use serde_json::json;

use dragoon_proto::models::{
    Artifact, LogChunk, LogStream, WorkerFinish, WorkerInitRequest, WorkerInitResponse,
    WorkerPollRequest, WorkerPollResponse, WorkerStatus,
};

#[derive(Clone)]
pub struct WorkerClient {
    base: String,
    http: reqwest::Client,
    token: Option<String>,
}

impl WorkerClient {
    pub fn new(base_url: impl Into<String>, verify_tls: bool) -> Result<Self> {
        let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(60));
        if !verify_tls {
            builder = builder.danger_accept_invalid_certs(true);
        }
        Ok(Self {
            base: base_url.into().trim_end_matches('/').to_string(),
            http: builder.build()?,
            token: None,
        })
    }

    pub fn set_token(&mut self, t: impl Into<String>) {
        self.token = Some(t.into());
    }

    fn auth_header(&self) -> Vec<(String, String)> {
        match &self.token {
            Some(t) => vec![("Authorization".into(), format!("Bearer {t}"))],
            None => vec![],
        }
    }

    pub async fn init(
        &self,
        name: &str,
        register_code: &str,
        client_pubkey_b64: Option<String>,
    ) -> Result<WorkerInitResponse> {
        let body = WorkerInitRequest {
            register_code: register_code.into(),
            name: name.into(),
            client_pubkey_b64,
        };
        let r = self
            .http
            .post(format!("{}/v1/worker/init", self.base))
            .json(&body)
            .send()
            .await?;
        if !r.status().is_success() {
            return Err(anyhow!("init failed: {}", r.status()));
        }
        Ok(r.json().await?)
    }

    pub async fn poll(
        &self,
        status: WorkerStatus,
        current_task_id: Option<&str>,
    ) -> Result<WorkerPollResponse> {
        let body = WorkerPollRequest {
            status,
            current_task_id: current_task_id.map(String::from),
        };
        let mut req = self.http.post(format!("{}/v1/worker/poll", self.base));
        for (k, v) in self.auth_header() {
            req = req.header(k, v);
        }
        let r = req.json(&body).send().await?;
        if !r.status().is_success() {
            return Err(anyhow!("poll failed: {}", r.status()));
        }
        Ok(r.json().await?)
    }

    pub async fn log(
        &self,
        task_id: &str,
        seq: u64,
        stream: LogStream,
        data: &[u8],
    ) -> Result<()> {
        let body = LogChunk {
            task_id: task_id.into(),
            seq,
            stream,
            data_b64: B64.encode(data),
        };
        let mut req = self.http.post(format!("{}/v1/worker/log", self.base));
        for (k, v) in self.auth_header() {
            req = req.header(k, v);
        }
        let r = req.json(&body).send().await?;
        if !r.status().is_success() {
            return Err(anyhow!("log failed: {}", r.status()));
        }
        Ok(())
    }

    pub async fn upload_blob(
        &self,
        task_id: &str,
        rel_path: &str,
        data: Vec<u8>,
        sha256: &str,
    ) -> Result<()> {
        let filename = rel_path
            .rsplit('/')
            .next()
            .unwrap_or("blob")
            .to_string();
        let part = multipart::Part::bytes(data)
            .file_name(filename)
            .mime_str("application/octet-stream")?;
        let form = multipart::Form::new()
            .text("task_id", task_id.to_string())
            .text("path", rel_path.to_string())
            .text("sha256", sha256.to_string())
            .part("file", part);
        let mut req = self.http.post(format!("{}/v1/worker/blob", self.base));
        for (k, v) in self.auth_header() {
            req = req.header(k, v);
        }
        let r = req.multipart(form).send().await?;
        if !r.status().is_success() {
            return Err(anyhow!("blob upload failed: {}", r.status()));
        }
        Ok(())
    }

    pub async fn finish(
        &self,
        task_id: &str,
        exit_code: Option<i32>,
        final_pwd: Option<String>,
        artifacts: Vec<Artifact>,
        error: Option<String>,
    ) -> Result<()> {
        let body = WorkerFinish {
            task_id: task_id.into(),
            exit_code,
            final_pwd,
            artifacts,
            error,
        };
        let mut req = self.http.post(format!("{}/v1/worker/finish", self.base));
        for (k, v) in self.auth_header() {
            req = req.header(k, v);
        }
        let r = req.json(&body).send().await?;
        if !r.status().is_success() {
            return Err(anyhow!("finish failed: {}", r.status()));
        }
        Ok(())
    }
}

// silence unused-import lint when this module is built independently
fn _silence() -> serde_json::Value {
    json!({})
}
