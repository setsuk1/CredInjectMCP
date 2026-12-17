//! External process Backend adapter. One trusted process is started for each
//! operation; there is no resident plugin runtime, shell, dynamic library
//! loading or credential-bearing public MCP tool.
use crate::daemon::UNAVAILABLE_GENERIC;
use crate::{
    model::{CredentialDescription, CredentialRecord, CredentialSummary},
    store::CredentialStore,
};
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{path::PathBuf, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};
use uuid::Uuid;

const PROTOCOL: &str = "credinject.backend/1";
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(20);

/// Operator-supplied trusted executable and fixed arguments.
/// Backend configuration is never taken from an Agent tool request.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessBackendConfig {
    pub command: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackendCapabilities {
    pub write: bool,
    pub revision: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpsertResult {
    pub id: Uuid,
    pub revision: String,
    pub field_names: Vec<String>,
}

#[derive(Clone)]
pub struct ProcessBackend {
    config: ProcessBackendConfig,
}

impl ProcessBackend {
    pub fn new(config: ProcessBackendConfig) -> Self {
        Self { config }
    }

    pub async fn capabilities(&self) -> Result<BackendCapabilities> {
        let (hello, _) = self.request(None).await?;
        let capabilities = hello
            .get("capabilities")
            .context("Backend missing capabilities")?;
        Ok(BackendCapabilities {
            write: capabilities.get("write").and_then(Value::as_bool) == Some(true),
            revision: capabilities.get("revision").and_then(Value::as_bool) == Some(true),
        })
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let (_, result) = self.request(Some((method, params))).await?;
        result.context("Backend reply has no result")
    }

    async fn request(&self, operation: Option<(&str, Value)>) -> Result<(Value, Option<Value>)> {
        if self.config.args.len() > 32 {
            bail!("external Backend has too many configured arguments");
        }
        if self.config.command.as_os_str().is_empty() {
            bail!("external Backend requires an executable command");
        }
        let mut child = Command::new(&self.config.command);
        child
            .args(&self.config.args)
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // A plugin must not write plaintext Credentials to its stderr.
            .stderr(Stdio::null());
        let mut process = child
            .spawn()
            .context("cannot launch configured external Backend")?;
        let mut input = process.stdin.take().context("backend has no stdin")?;
        let mut output = BufReader::new(process.stdout.take().context("backend has no stdout")?);

        let operation = async {
            write_packet(
                &mut input,
                1,
                "backend.initialize",
                json!({
                    "protocol": PROTOCOL,
                    "client": {"name":"credinject", "version":"0.1.0"}
                }),
            )
            .await?;
            let hello = read_reply(&mut output, 1, "backend.initialize", &Value::Null).await?;
            if hello.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
                bail!("external Backend returned an incompatible protocol");
            }
            let capabilities = hello
                .get("capabilities")
                .context("Backend missing capabilities")?;

            let result = if let Some((method, params)) = operation {
                require_operation_capability(capabilities, method, &params)?;
                write_packet(&mut input, 2, method, params.clone()).await?;
                // Closing stdin (not merely flushing) lets one-shot providers
                // finish their read loop, exit cleanly and release their process.
                drop(input);
                Some(read_reply(&mut output, 2, method, &params).await?)
            } else {
                // Capability inspection is itself a complete one-shot call.
                drop(input);
                None
            };
            if !process
                .wait()
                .await
                .context("Backend process wait failed")?
                .success()
            {
                bail!("external Backend exited unsuccessfully");
            }
            Ok::<(Value, Option<Value>), anyhow::Error>((hello, result))
        };
        match tokio::time::timeout(TIMEOUT, operation).await {
            Ok(result) => result,
            Err(_) => bail!("external Backend request timed out"),
        }
    }

    pub async fn resolve_with_revision(
        &self,
        id: Uuid,
    ) -> Result<(CredentialRecord, Option<String>)> {
        let result = self
            .call("backend.resolve", json!({"id":id,"requested_fields":null}))
            .await?;
        let revision = match result.get("revision") {
            None | Some(Value::Null) => None,
            Some(Value::String(revision)) if !revision.is_empty() => Some(revision.clone()),
            Some(_) => bail!("invalid Backend revision"),
        };
        let record: CredentialRecord = serde_json::from_value(result)
            .map_err(|_| anyhow!("invalid Backend Credential record"))?;
        if record.id != id {
            bail!("Backend returned a different Credential");
        }
        crate::http::validate_credential(&record)?;
        Ok((record, revision))
    }

    pub async fn upsert(
        &self,
        mode: &str,
        record: &CredentialRecord,
        expected_revision: Option<&str>,
    ) -> Result<UpsertResult> {
        match mode {
            "create" if expected_revision.is_none() => {}
            "update" if expected_revision.is_some_and(|revision| !revision.is_empty()) => {}
            "create" | "update" => bail!("invalid Backend write request"),
            _ => bail!("invalid Backend write request"),
        }
        let result = self
            .call(
                "backend.upsert",
                json!({
                    "mode":mode,
                    "id":record.id,
                    "expected_revision":expected_revision,
                    "record":record,
                }),
            )
            .await?;
        let response: UpsertResult =
            serde_json::from_value(result).map_err(|_| anyhow!("invalid Backend write result"))?;
        if response.id != record.id || response.revision.is_empty() {
            bail!("invalid Backend write result");
        }
        let mut names = std::collections::BTreeSet::new();
        if response
            .field_names
            .iter()
            .any(|name| name.trim().is_empty() || !names.insert(name))
        {
            bail!("invalid Backend write result");
        }
        Ok(response)
    }

    pub async fn remove(&self, id: Uuid, expected_revision: &str) -> Result<()> {
        let result = self
            .call(
                "backend.remove",
                json!({"id":id,"expected_revision":expected_revision}),
            )
            .await?;
        let response: RemoveResult =
            serde_json::from_value(result).map_err(|_| anyhow!("invalid Backend remove result"))?;
        if response.id != id || !response.removed {
            bail!("invalid Backend remove result");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct RemoveResult {
    id: Uuid,
    removed: bool,
}

fn require_operation_capability(capabilities: &Value, method: &str, params: &Value) -> Result<()> {
    let has = |name: &str| capabilities.get(name).and_then(Value::as_bool) == Some(true);
    let supported = match method {
        "backend.list" => has("list"),
        "backend.describe" => has("describe"),
        "backend.resolve" => has("resolve"),
        "backend.upsert" => {
            if params.get("mode").and_then(Value::as_str) == Some("update") && !has("revision") {
                bail!("Backend does not support requested write operation");
            }
            has("write")
        }
        "backend.remove" => has("write"),
        _ => bail!("unsupported Backend operation"),
    };
    if !supported {
        if matches!(method, "backend.upsert" | "backend.remove") {
            bail!("Backend does not support requested write operation");
        }
        bail!("Backend does not support requested read operation");
    }
    Ok(())
}

async fn write_packet(
    writer: &mut tokio::process::ChildStdin,
    id: u64,
    method: &str,
    params: Value,
) -> Result<()> {
    let request = serde_json::to_vec(&json!({
        "jsonrpc":"2.0", "id":id, "method":method, "params":params
    }))?;
    if request.len() > MAX_RESPONSE {
        bail!("Backend request too large");
    }
    writer.write_all(&request).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

async fn read_reply<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    expected_id: u64,
    method: &str,
    params: &Value,
) -> Result<Value> {
    // Read one bounded line. Do not let a malformed plugin allocate unbounded
    // response memory or treat stdout diagnostic text as RPC results.
    let mut line = Vec::new();
    loop {
        let fragment = reader.fill_buf().await?;
        if fragment.is_empty() {
            bail!("external Backend closed before RPC reply");
        }
        let stop = fragment.iter().position(|byte| *byte == b'\n');
        let amount = stop.map_or(fragment.len(), |at| at + 1);
        if line.len().saturating_add(amount) > MAX_RESPONSE {
            bail!("external Backend reply exceeds 8 MiB");
        }
        line.extend_from_slice(&fragment[..amount]);
        reader.consume(amount);
        if stop.is_some() {
            break;
        }
    }
    let reply: Value =
        serde_json::from_slice(&line).map_err(|_| anyhow!("invalid Backend JSON reply"))?;
    if reply.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || reply.get("id").and_then(Value::as_u64) != Some(expected_id)
    {
        bail!("external Backend reply ID/protocol mismatch");
    }
    if let Some(error) = reply.get("error") {
        // Backend-controlled message/data text may contain credential values.
        // Only the stable code is inspected; its text is never forwarded.
        let code = error
            .get("data")
            .and_then(|data| data.get("code"))
            .and_then(Value::as_str);
        bail!("{}", mapped_backend_error(code, method, params));
    }
    reply
        .get("result")
        .cloned()
        .context("Backend reply has no result")
}

fn mapped_backend_error(code: Option<&str>, method: &str, params: &Value) -> &'static str {
    match code {
        Some("CONFLICT")
            if method == "backend.upsert"
                && params.get("mode").and_then(Value::as_str) == Some("create") =>
        {
            "credential already exists"
        }
        Some("CONFLICT") => {
            "credential changed while updating; refusing to overwrite a concurrent edit"
        }
        Some("NOT_FOUND" | "ACCESS_DENIED") => UNAVAILABLE_GENERIC,
        Some("LOCKED") => "external Backend is locked",
        Some("UNAVAILABLE") => "external Backend unavailable",
        Some("TIMEOUT") => "external Backend request timed out",
        Some("UNSUPPORTED") => "Backend does not support requested write operation",
        Some("INVALID_DATA") => "external Backend rejected invalid credential data",
        _ => "external Backend rejected the requested operation",
    }
}

#[async_trait]
impl CredentialStore for ProcessBackend {
    async fn list(&self) -> Result<Vec<CredentialSummary>> {
        let result = self
            .call("backend.list", json!({"limit":1000,"cursor":null}))
            .await?;
        if !result.get("next_cursor").is_none_or(Value::is_null) {
            bail!("Backend list exceeds supported 1000 entries; pagination not implemented");
        }
        let values = result
            .get("items")
            .context("Backend list has no items")?
            .clone();
        let mut records: Vec<CredentialSummary> =
            serde_json::from_value(values).map_err(|_| anyhow!("invalid Backend list metadata"))?;
        if records.len() > 1000 {
            bail!("Backend returned too many Credentials");
        }
        let mut seen = std::collections::BTreeSet::new();
        for item in &records {
            if !seen.insert(item.id) {
                bail!("Backend returned duplicate Credential UUIDs");
            }
        }
        records.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(records)
    }

    async fn describe(&self, id: Uuid) -> Result<CredentialDescription> {
        let result = self.call("backend.describe", json!({"id":id})).await?;
        let mut adapted = result;
        if adapted.get("available_fields").is_none()
            && let Some(fields) = adapted.get("field_names").cloned()
        {
            adapted["available_fields"] = fields;
        }
        let record: CredentialDescription = serde_json::from_value(adapted)
            .map_err(|_| anyhow!("invalid Backend Credential metadata"))?;
        if record.id != id {
            bail!("Backend described a different Credential");
        }
        Ok(record)
    }

    async fn resolve(&self, id: Uuid) -> Result<CredentialRecord> {
        self.resolve_with_revision(id)
            .await
            .map(|(record, _)| record)
    }
}

