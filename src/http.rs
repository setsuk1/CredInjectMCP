use crate::model::CredentialRecord;
use anyhow::{Context, Result, bail};
use base64::Engine;
use reqwest::{Url, header::HeaderName};
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
const INLINE_LIMIT: usize = 256 * 1024;
const DEFAULT_CURL_MAX_TIME_SECONDS: u64 = 30;
const DEFAULT_CURL_CONNECT_TIMEOUT_SECONDS: u64 = 10;
const CURL_TIMEOUT_MARGIN_SECONDS: u64 = 10;

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    #[default]
    Auto,
    Inline,
    File,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpRequest {
    pub credential_id: String,
    /// Target URL (http or https).
    #[serde(default)]
    pub url: Option<String>,
    /// curl --config fragment; see tool description.
    pub curl_config: String,
    #[serde(default)]
    pub response_mode: ResponseMode,
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default)]
struct CurlTimeouts {
    max_time_seconds: Option<u64>,
    connect_timeout_seconds: Option<u64>,
    retry_max_time_seconds: Option<u64>,
}

impl CurlTimeouts {
    fn request_budget_seconds(self) -> u64 {
        match (self.max_time_seconds, self.retry_max_time_seconds) {
            (Some(max_time), Some(retry_max_time)) => max_time.max(retry_max_time),
            (Some(max_time), None) => max_time,
            (None, Some(retry_max_time)) => retry_max_time,
            (None, None) => DEFAULT_CURL_MAX_TIME_SECONDS,
        }
    }

    fn curl_max_time_seconds(self) -> u64 {
        self.max_time_seconds
            .or(self.retry_max_time_seconds)
            .unwrap_or(DEFAULT_CURL_MAX_TIME_SECONDS)
    }

    fn curl_connect_timeout_seconds(self) -> u64 {
        self.connect_timeout_seconds
            .unwrap_or(DEFAULT_CURL_CONNECT_TIMEOUT_SECONDS)
    }

    fn outer_timeout(self) -> Duration {
        Duration::from_secs(self.request_budget_seconds() + CURL_TIMEOUT_MARGIN_SECONDS)
    }
}

#[derive(Clone)]
pub struct HttpExecutor {
    ca_file: Option<PathBuf>,
    output: Arc<Mutex<Vec<RetainedRoot>>>,
}

struct RetainedRoot {
    directory: TempDir,
    identity: RootIdentity,
    #[cfg(unix)]
    directory_handle: std::fs::File,
}

#[cfg(unix)]
type DisarmedRoot = std::fs::File;

#[cfg(windows)]
type DisarmedRoot = ();

#[cfg(unix)]
#[derive(Clone, Copy)]
struct RootIdentity {
    device: u64,
    inode: u64,
    owner: u32,
}

#[cfg(windows)]
struct RootIdentity {
    marker_name: String,
}

impl RetainedRoot {
    fn new(directory: TempDir) -> Result<Self> {
        // The owner marker lets the next `serve` sweep this root once this
        // process is gone (Drop never runs after a kill).
        #[cfg(unix)]
        crate::temp_sweep::write_owner_marker(directory.path())?;
        #[cfg(unix)]
        let directory_handle = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(directory.path())
                .context("cannot inspect private HTTP temporary directory")?
        };
        #[cfg(unix)]
        let metadata = directory_handle
            .metadata()
            .context("cannot inspect private HTTP temporary directory")?;
        #[cfg(windows)]
        let metadata = std::fs::symlink_metadata(directory.path())
            .context("cannot inspect private HTTP temporary directory")?;
        let identity = RootIdentity::capture(directory.path(), &metadata)?;
        #[cfg(unix)]
        if !identity.matches(
            directory.path(),
            &std::fs::symlink_metadata(directory.path())
                .context("cannot verify private HTTP temporary directory identity")?,
        ) {
            bail!("cannot verify private HTTP temporary directory identity");
        }
        Ok(Self {
            directory,
            identity,
            #[cfg(unix)]
            directory_handle,
        })
    }

    fn is_valid(&self) -> bool {
        let Ok(metadata) = std::fs::symlink_metadata(self.directory.path()) else {
            return false;
        };
        self.identity.matches(self.directory.path(), &metadata)
    }

    fn disarm(self) -> DisarmedRoot {
        #[cfg(unix)]
        let directory_handle = self.directory_handle;
        let path = self.directory.keep();
        std::mem::forget(path);
        #[cfg(unix)]
        {
            directory_handle
        }
        #[cfg(windows)]
        {}
    }
}

#[cfg(unix)]
impl RootIdentity {
    fn capture(_path: &Path, metadata: &std::fs::Metadata) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            owner: metadata.uid(),
        })
    }

    fn matches(&self, _path: &Path, metadata: &std::fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && self.owner == unsafe { libc::geteuid() }
            && metadata.uid() == self.owner
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
    }
}

#[cfg(windows)]
impl RootIdentity {
    fn capture(path: &Path, _metadata: &std::fs::Metadata) -> Result<Self> {
        let marker_name = crate::temp_sweep::write_owner_marker(path)?;
        Ok(Self { marker_name })
    }

    fn matches(&self, path: &Path, metadata: &std::fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        // %TEMP% is per-user on Windows; reject reparse points (including
        // junctions) and rely on that private parent instead of unstable file IDs.
        metadata.is_dir()
            && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && std::fs::symlink_metadata(path.join(&self.marker_name))
                .is_ok_and(|marker| marker.is_file() && !marker.file_type().is_symlink())
    }
}

impl HttpExecutor {

    /// Reuse the system curl for network I/O. The credential-bearing curl
    /// configuration is sent on stdin, never saved as a file or argv.
    pub fn with_ca_file(ca_file: Option<&Path>) -> Result<Self> {
        if let Some(path) = ca_file {
            let metadata = std::fs::metadata(path).context("cannot read HTTPS CA bundle")?;
            if !metadata.is_file() || metadata.len() > 1024 * 1024 {
                bail!("HTTPS CA bundle must be a regular PEM file of at most 1 MiB");
            }
            let pem = std::fs::read(path).context("cannot read HTTPS CA bundle")?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .context("invalid HTTPS CA certificate bundle")?;
            if certs.is_empty() {
                bail!("HTTPS CA bundle contains no certificates");
            }
        }
        Ok(Self {
            ca_file: ca_file.map(Path::to_path_buf),
            output: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Allocate a response file under a retained private root. Reuse the most
    /// recent root only while its recorded identity remains valid; otherwise
    /// disarm it and create a fresh, unpredictable private root.
    fn output_file(&self, prefix: &str) -> Result<tempfile::NamedTempFile> {
        let mut roots = self
            .output
            .lock()
            .map_err(|_| anyhow::anyhow!("HTTP temporary directory lock poisoned"))?;
        let parent = std::env::temp_dir();
        let retire_root = roots.last().is_some_and(|root| !root.is_valid());
        #[cfg(unix)]
        let _retired_root: Option<DisarmedRoot> = if retire_root {
            Some(roots.pop().unwrap().disarm())
        } else {
            None
        };
        #[cfg(windows)]
        if retire_root {
            roots.pop().unwrap().disarm();
        }
        let path = if let Some(root) = roots.last() {
            root.directory.path().to_path_buf()
        } else {
            let directory = tempfile::Builder::new()
                .prefix("credinject-")
                .tempdir_in(&parent)
                .with_context(|| {
                    format!(
                        "cannot create private HTTP temporary directory under {}",
                        parent.display()
                    )
                })?;
            let root = RetainedRoot::new(directory)?;
            let path = root.directory.path().to_path_buf();
            roots.push(root);
            path
        };
        tempfile::Builder::new()
            .prefix(prefix)
            .tempfile_in(&path)
            .with_context(|| format!("cannot create HTTP temporary file in {}", path.display()))
    }

    /// Execute the exact record that the daemon has already authorized.
    /// Re-resolving here could use changed policy or credential material.
    pub async fn execute_record(
        &self,
        input: HttpRequest,
        credential: CredentialRecord,
    ) -> Result<Value> {
        let id = Uuid::parse_str(&input.credential_id).context("invalid credential ID")?;
        if credential.id != id {
            bail!("authorized credential does not match request");
        }
        validate_credential(&credential)?;
        let url = validate_request_url(&credential, input.url.as_deref())?;
        let options = render_credential_curl_config(&input.curl_config, &credential)?;
        let curl_timeouts = curl_timeout_settings(&options)?;
        let redaction_values = curl_config_user_value(&options)
            .map(|value| {
                if value.contains(':') {
                    value
                } else {
                    format!("{value}:")
                }
            })
            .into_iter()
            .collect::<Vec<_>>();
        let config = format!("url = {}\n{}\n", curl_quote(url.as_str())?, options);
        let (status, safe_headers, bytes, truncated) = self
            .run_curl(config, input.max_response_bytes, curl_timeouts)
            .await?;
        self.format_authenticated_result_with_redaction_values(
            status,
            safe_headers,
            bytes,
            truncated,
            input.response_mode,
            &credential,
            &redaction_values,
        )
    }


    #[allow(clippy::too_many_arguments)]
    fn format_authenticated_result_with_redaction_values(
        &self,
        status: u16,
        safe_headers: BTreeMap<String, String>,
        bytes: Vec<u8>,
        truncated: bool,
        response_mode: ResponseMode,
        credential: &CredentialRecord,
        redaction_values: &[String],
    ) -> Result<Value> {
        let content_type = safe_headers
            .get("content-type")
            .cloned()
            .unwrap_or_default();
        for secret in std::iter::once(&credential.secret)
            .chain(credential.fields.values())
            .filter(|value| value.len() >= 4)
        {
            for candidate in redaction_candidates(secret) {
                if bytes
                    .windows(candidate.len())
                    .any(|part| part == candidate.as_bytes())
                    || safe_headers
                        .values()
                        .any(|header| header.contains(&candidate))
                {
                    if safe_headers
                        .values()
                        .any(|header| header.contains(&candidate))
                    {
                        bail!(
                            "upstream response header contains a credential value; response withheld"
                        );
                    }
                    bail!("upstream response contains a credential value; response withheld");
                }
            }
        }
        let default_basic = credential
            .fields
            .get("username")
            .zip(credential.fields.get("password"))
            .map(|(user, password)| format!("{user}:{password}"));
        for value in redaction_values.iter().chain(default_basic.iter()) {
            for candidate in redaction_candidates(value) {
                if bytes
                    .windows(candidate.len())
                    .any(|part| part == candidate.as_bytes())
                    || safe_headers
                        .values()
                        .any(|header| header.contains(&candidate))
                {
                    if safe_headers
                        .values()
                        .any(|header| header.contains(&candidate))
                    {
                        bail!(
                            "upstream response header contains a credential value; response withheld"
                        );
                    }
                    bail!("upstream response contains a credential value; response withheld");
                }
            }
        }
        let output = self.format_output(bytes, response_mode, truncated)?;
        Ok(
            json!({ "status": status, "ok": (200..300).contains(&status), "content_type": content_type, "headers": safe_headers, "output": output }),
        )
    }

    async fn run_curl(
        &self,
        config: String,
        max_response_bytes: Option<usize>,
        curl_timeouts: CurlTimeouts,
    ) -> Result<(u16, BTreeMap<String, String>, Vec<u8>, bool)> {
        // The temporary file contains only server response headers. Secrets
        // and request configuration remain entirely in memory / curl stdin.
        let temp_parent = std::env::temp_dir();
        let header_root = tempfile::Builder::new()
            .prefix("credinject-")
            .tempdir_in(&temp_parent)
            .with_context(|| {
                format!(
                    "cannot create private HTTP temporary directory under {}",
                    temp_parent.display()
                )
            })?;
        let header_file = tempfile::Builder::new()
            .prefix("curl-headers-")
            .tempfile_in(header_root.path())
            .with_context(|| {
                format!(
                    "cannot create HTTP response header file in {}",
                    header_root.path().display()
                )
            })?;
        let header_path = header_file.into_temp_path();
        let mut command = Command::new(crate::tools::program("curl"));
        command
            .kill_on_drop(true)
            .arg("--disable")
            .arg("--silent")
            .arg("--globoff");
        for argument in curl_timeout_args(curl_timeouts) {
            command.arg(argument);
        }
        command
            .arg("--proto")
            .arg("=http,https")
            .arg("--dump-header")
            .arg(&header_path)
            .arg("--config")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // curl stderr can include credential-bearing URL query strings.
            .stderr(Stdio::null());
        if let Some(ca_file) = &self.ca_file {
            command.arg("--cacert").arg(ca_file);
        }
        let mut child = command.spawn().context(
            "cannot start curl (looked up next to credinject or on PATH): install curl and make sure curl is on PATH",
        )?;
        let mut stdin = child
            .stdin
            .take()
            .context("cannot open curl config stdin")?;
        let mut stdout = child
            .stdout
            .take()
            .context("cannot open curl response stdout")?;
        let limit = max_response_bytes
            .unwrap_or(MAX_BODY_BYTES)
            .clamp(1, MAX_BODY_BYTES);
        let writer = async move {
            stdin
                .write_all(config.as_bytes())
                .await
                .context("cannot write curl configuration")?;
            stdin
                .shutdown()
                .await
                .context("cannot close curl config stdin")?;
            Ok::<(), anyhow::Error>(())
        };
        let reader = async move {
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut truncated = false;
            loop {
                let read = stdout
                    .read(&mut chunk)
                    .await
                    .context("cannot read curl response")?;
                if read == 0 {
                    break;
                }
                let available = limit.saturating_sub(bytes.len());
                bytes.extend_from_slice(&chunk[..available.min(read)]);
                truncated |= read > available;
            }
            Ok::<_, anyhow::Error>((bytes, truncated))
        };
        let waiter = async { child.wait().await.context("cannot wait for curl") };
        let result = tokio::time::timeout(curl_timeouts.outer_timeout(), async {
            tokio::try_join!(writer, reader, waiter)
        })
        .await;
        let (_, (bytes, truncated), result) = match result {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                child.kill().await.context("cannot stop timed-out curl")?;
                bail!("curl request timed out");
            }
        };
        if !result.success() {
            let reason = match result.code() {
                Some(6) => "DNS resolution failed",
                Some(7) => "connection failed",
                Some(28) => "connection or response timed out",
                Some(35 | 51 | 60) => "TLS or certificate verification failed",
                Some(52) => "server returned no response",
                Some(56) => "response connection failed",
                _ => "HTTP transport failed",
            };
            bail!("curl: {reason} (exit {})", result.code().unwrap_or(-1));
        }
        let raw = std::fs::read(&header_path).context("cannot read curl response headers")?;
        if raw.len() > 256 * 1024 {
            bail!("HTTP response headers exceed 256 KiB");
        }
        let (status, headers) = parse_curl_headers(&raw)?;
        Ok((status, headers, bytes, truncated))
    }

    fn format_output(
        &self,
        bytes: Vec<u8>,
        requested_mode: ResponseMode,
        truncated: bool,
    ) -> Result<Value> {
        let mode = match requested_mode {
            ResponseMode::Auto => {
                if bytes.len() > INLINE_LIMIT || std::str::from_utf8(&bytes).is_err() {
                    ResponseMode::File
                } else {
                    ResponseMode::Inline
                }
            }
            other => other,
        };
        let output = match mode {
            ResponseMode::File => {
                let file = self.output_file("response-")?;
                let (mut file, path) = file.keep()?;
                use std::io::Write;
                if let Err(error) = file.write_all(&bytes) {
                    let _ = std::fs::remove_file(&path);
                    return Err(error.into());
                }
                json!({
                    "type": "file", "path": path.to_string_lossy(),
                    "size": bytes.len(), "truncated": truncated
                })
            }
            ResponseMode::Inline | ResponseMode::Auto => match String::from_utf8(bytes) {
                Ok(text) => {
                    json!({"type":"inline", "encoding":"utf-8", "body":text, "truncated":truncated})
                }
                Err(error) => {
                    json!({"type":"inline", "encoding":"base64", "body":base64::engine::general_purpose::STANDARD.encode(error.into_bytes()), "truncated":truncated})
                }
            },
        };
        Ok(output)
    }
}

/// Credential placeholders are substituted only inside curl's quoted option
/// values. curl itself parses the option grammar; CredInject does not parse
/// shell command strings or reimplement HTTP features.
fn render_credential_curl_config(template: &str, record: &CredentialRecord) -> Result<String> {
    if template.len() > 256 * 1024 {
        bail!("curl configuration exceeds 256 KiB");
    }
    validate_credential_curl_config(template)?;
    if template.lines().any(|line| {
        line.trim_start_matches(|ch: char| is_ascii_whitespace_char(ch))
            .starts_with('#')
            && line.contains("{{credential.")
    }) {
        bail!("credential placeholders must occur inside curl quoted values");
    }

    let mut rendered = String::with_capacity(template.len());
    let mut used_credential = false;
    let mut remaining = template;
    let mut quoted = false;
    let mut escaped = false;
    while !remaining.is_empty() {
        if let Some(rest) = remaining.strip_prefix("{{credential.") {
            used_credential = true;
            if !quoted {
                bail!("credential placeholders must occur inside curl quoted values");
            }
            let end = rest
                .find("}}")
                .context("unterminated credential placeholder")?;
            let specification = &rest[..end];
            let (name, encoding) = match specification.rsplit_once(':') {
                Some((field, encoding)) => (field, encoding),
                None => (specification, "raw"),
            };
            if name.trim().is_empty()
                || name.chars().any(|c| c.is_control() || c == '{' || c == '}')
            {
                bail!("invalid credential field name in curl_config");
            }
            let original = credential_field(record, name)?;
            let value = crate::deployment::encode_credential_value(original, encoding)?;
            let wrapped = curl_quote(&value)?;
            rendered.push_str(&wrapped[1..wrapped.len() - 1]);
            remaining = &rest[end + 2..];
            continue;
        }
        let ch = remaining.chars().next().expect("non-empty remainder");
        rendered.push(ch);
        if ch == '"' && !escaped {
            quoted = !quoted;
        }
        if ch == '\n' {
            quoted = false;
        }
        escaped = ch == '\\' && !escaped;
        if ch != '\\' {
            escaped = false;
        }
        remaining = &remaining[ch.len_utf8()..];
    }
    if !used_credential {
        bail!(
            "curl_config has no credential placeholder; use ordinary curl for uncredentialed requests"
        );
    }
    // Credential values can themselves begin with curl's file-input markers.
    // Validate the full grammar and decoded values again after substitution.
    validate_credential_curl_config(&rendered)?;
    Ok(rendered)
}

struct ParsedCurlConfigLine {
    token: String,
    option: String,
    has_separator: bool,
    value: Option<String>,
}

fn curl_config_option_error(token: &str, reason: &str) -> anyhow::Error {
    let token = token
        .chars()
        .filter(|ch| !ch.is_control())
        .take(40)
        .collect::<String>();
    let token = if token.is_empty() {
        "<empty>".to_owned()
    } else {
        token
    };
    anyhow::anyhow!("curl_config option '{}' {}", token, reason)
}

fn curl_config_line_token(line: &str) -> String {
    line.trim_start_matches(|ch: char| is_ascii_whitespace_char(ch))
        .chars()
        .take_while(|ch| !is_ascii_whitespace_char(*ch) && *ch != '=' && *ch != ':')
        .collect()
}

fn is_ascii_whitespace_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r' | '\u{000b}' | '\u{000c}')
}

fn parse_curl_config_line(line: &str) -> Result<Option<ParsedCurlConfigLine>> {
    let significant = line.trim_start_matches(|ch: char| is_ascii_whitespace_char(ch));
    if significant.is_empty() || significant.starts_with('#') {
        return Ok(None);
    }

    // Only ASCII spaces are syntax whitespace. Tabs and other curl-specific
    // separators are rejected so curl cannot parse a different option/value.
    let line = line.trim_start_matches(' ');
    let token_end = line.find([' ', '\t', '=', ':']).unwrap_or(line.len());
    let token = if token_end == 0 {
        curl_config_line_token(line)
    } else {
        line[..token_end].to_owned()
    };
    let raw_name = if let Some(name) = token.strip_prefix("--") {
        name
    } else if token.starts_with('-') {
        let short_token = token.chars().take(2).collect::<String>();
        return Err(curl_config_option_error(&short_token, "is not allowed"));
    } else {
        token.as_str()
    };
    if raw_name.is_empty()
        || !raw_name
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '.')
    {
        return Err(curl_config_option_error(&token, "has invalid syntax"));
    }
    let option = raw_name.to_owned();

    let mut rest = &line[token_end..];
    let spaces = rest.len() - rest.trim_start_matches(' ').len();
    rest = &rest[spaces..];
    if rest.starts_with('=') || rest.starts_with(':') {
        rest = &rest[1..];
        rest = rest.trim_start_matches(' ');
    } else if spaces == 0 && !rest.is_empty() {
        return Err(curl_config_option_error(&token, "has invalid syntax"));
    }
    if rest.starts_with('\t') {
        return Err(curl_config_option_error(&token, "has invalid syntax"));
    }

    let value = if rest.is_empty() {
        None
    } else {
        Some(
            parse_curl_config_quoted_value(rest)
                .map_err(|()| curl_config_option_error(&token, "has invalid syntax"))?,
        )
    };
    Ok(Some(ParsedCurlConfigLine {
        token,
        option,
        has_separator: token_end < line.len(),
        value,
    }))
}

fn parse_curl_config_quoted_value(raw: &str) -> std::result::Result<String, ()> {
    let mut chars = raw.chars();
    if chars.next() != Some('"') {
        return Err(());
    }
    let mut decoded = String::with_capacity(raw.len());
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                return if chars.all(|tail| tail == ' ') {
                    Ok(decoded)
                } else {
                    Err(())
                };
            }
            '\\' => match chars.next().ok_or(())? {
                '\\' => decoded.push('\\'),
                '"' => decoded.push('"'),
                't' => decoded.push('\t'),
                'n' => decoded.push('\n'),
                'r' => decoded.push('\r'),
                'v' => decoded.push('\u{000b}'),
                _ => return Err(()),
            },
            ch if ch.is_control() => return Err(()),
            ch => decoded.push(ch),
        }
    }
    Err(())
}

fn curl_config_option(name: &str) -> Option<(&'static str, bool)> {
    Some(match name {
        "header" => ("header", true),
        "user" => ("user", false),
        "get" => ("get", false),
        "data" => ("data", true),
        "data-raw" => ("data-raw", false),
        "data-binary" => ("data-binary", true),
        "data-urlencode" => ("data-urlencode", true),
        "form" => ("form", true),
        "form-string" => ("form-string", false),
        "request" => ("request", false),
        "user-agent" => ("user-agent", false),
        "referer" => ("referer", false),
        "cookie" => ("cookie", true),
        "compressed" => ("compressed", false),
        "http1.1" => ("http1.1", false),
        "http2" => ("http2", false),
        "max-time" => ("max-time", false),
        "connect-timeout" => ("connect-timeout", false),
        "retry" => ("retry", false),
        "retry-delay" => ("retry-delay", false),
        "retry-max-time" => ("retry-max-time", false),
        "insecure" => ("insecure", false),
        _ => return None,
    })
}

fn curl_config_option_is_boolean(option: &str) -> bool {
    matches!(
        option,
        "compressed" | "http1.1" | "http2" | "get" | "insecure"
    )
}

fn curl_timeout_args(timeouts: CurlTimeouts) -> Vec<String> {
    vec![
        "--max-time".into(),
        timeouts.curl_max_time_seconds().to_string(),
        "--connect-timeout".into(),
        timeouts.curl_connect_timeout_seconds().to_string(),
    ]
}

fn curl_timeout_settings(config: &str) -> Result<CurlTimeouts> {
    let mut timeouts = CurlTimeouts::default();
    for line in config.lines() {
        let Some(parsed) = parse_curl_config_line(line)? else {
            continue;
        };
        let Some((canonical, _)) = curl_config_option(&parsed.option) else {
            continue;
        };
        let slot = match canonical {
            "max-time" => &mut timeouts.max_time_seconds,
            "connect-timeout" => &mut timeouts.connect_timeout_seconds,
            "retry-max-time" => &mut timeouts.retry_max_time_seconds,
            _ => continue,
        };
        let value = parsed.value.as_deref().unwrap_or_default();
        let seconds = value
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| value.parse::<u64>().ok())
            .flatten()
            .filter(|value| (1..=600).contains(value));
        *slot = Some(seconds.ok_or_else(|| {
            anyhow::anyhow!(
                "curl_config option '{}' must be an integer in 1..=600 seconds",
                canonical
            )
        })?);
    }
    Ok(timeouts)
}

fn validate_credential_curl_config(config: &str) -> Result<()> {
    for line in config.lines() {
        let Some(parsed) = parse_curl_config_line(line)? else {
            continue;
        };
        let Some((canonical, reads_files)) = curl_config_option(&parsed.option) else {
            return Err(curl_config_option_error(&parsed.token, "is not allowed"));
        };
        if curl_config_option_is_boolean(canonical) {
            if parsed.has_separator || parsed.value.is_some() {
                return Err(curl_config_option_error(
                    &parsed.token,
                    "has invalid syntax",
                ));
            }
        } else if parsed.value.is_none() {
            return Err(curl_config_option_error(
                &parsed.token,
                "requires a quoted value",
            ));
        }
        let value = parsed.value.as_deref().unwrap_or_default();
        if canonical == "request"
            && !matches!(
                value,
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            )
        {
            return Err(curl_config_option_error(
                &parsed.token,
                "is not a supported HTTP method",
            ));
        }
        if curl_config_value_has_disallowed_controls(canonical, value) {
            return Err(curl_config_option_error(
                &parsed.token,
                "has invalid control characters",
            ));
        }
        if canonical == "user" && value.starts_with('@') {
            return Err(curl_config_option_error(
                &parsed.token,
                "cannot read a file",
            ));
        }
        if reads_files && curl_config_value_reads_file(canonical, value) {
            return Err(curl_config_option_error(
                &parsed.token,
                "cannot read a file",
            ));
        }
    }
    curl_timeout_settings(config)?;
    Ok(())
}

fn curl_config_value_has_disallowed_controls(option: &str, value: &str) -> bool {
    let body_option = matches!(
        option,
        "data" | "data-raw" | "data-binary" | "data-urlencode" | "form" | "form-string"
    );
    value.chars().any(|ch| {
        let control = ch <= '\u{001f}' || ch == '\u{007f}';
        control && !(body_option && matches!(ch, '\n' | '\t'))
    })
}

fn curl_config_value_reads_file(option: &str, value: &str) -> bool {
    match option {
        "form" => {
            value.starts_with('@')
                || value.starts_with('<')
                || value.split(';').any(|part| {
                    part.split_once('=')
                        .is_some_and(|(_, value)| value.starts_with('@') || value.starts_with('<'))
                })
        }
        "data-urlencode" => {
            value.starts_with('@') || value.find('@').is_some_and(|at| !value[..at].contains('='))
        }
        "header" => value.starts_with('@'),
        "cookie" => value.starts_with('@') || !value.contains('='),
        "data" | "data-binary" => value.starts_with('@'),
        _ => false,
    }
}

fn curl_config_user_value(config: &str) -> Option<String> {
    config
        .lines()
        .filter_map(|line| parse_curl_config_line(line).ok().flatten())
        .filter(|line| line.option == "user")
        .filter_map(|line| line.value)
        .next_back()
}

fn redaction_candidates(value: &str) -> Vec<String> {
    let rfc3986 = crate::deployment::encode_credential_value(value, "urlencode")
        .unwrap_or_else(|_| value.to_owned());
    let form = url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>();
    let mut candidates = vec![
        value.to_owned(),
        rfc3986.clone(),
        lowercase_percent_escapes(&rfc3986),
        form.clone(),
        lowercase_percent_escapes(&form),
    ];
    if let Ok(json) = crate::deployment::encode_credential_value(value, "json") {
        candidates.push(json);
    }
    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::URL_SAFE,
    ] {
        let encoded = engine.encode(value.as_bytes());
        candidates.push(encoded.clone());
        candidates.push(encoded.trim_end_matches('=').to_owned());
    }
    candidates.retain(|candidate| candidate.len() >= 4);
    candidates.sort_by_key(|item| std::cmp::Reverse(item.len()));
    candidates.dedup();
    candidates
}

fn lowercase_percent_escapes(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        output.push(ch);
        if ch == '%' {
            for _ in 0..2 {
                if let Some(hex) = chars.next() {
                    output.push(hex.to_ascii_lowercase());
                }
            }
        }
    }
    output
}

/// curl config is passed on stdin: escape every value as one quoted line.
/// An Agent-supplied URL, header or secret cannot create extra curl options.
fn curl_quote(value: &str) -> Result<String> {
    let mut result = String::from("\"");
    for character in value.chars() {
        match character {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '\r' => result.push_str("\\r"),
            '\n' => result.push_str("\\n"),
            '\t' => result.push_str("\\t"),
            '\0' => bail!("curl config cannot encode NUL bytes"),
            ch if ch.is_control() => bail!("unsupported control byte in curl config"),
            ch => result.push(ch),
        }
    }
    result.push('"');
    Ok(result)
}

/// Take the last response block: proxies and servers may emit interim 100
/// responses. Do not return Set-Cookie or arbitrary response headers.
fn parse_curl_headers(raw: &[u8]) -> Result<(u16, BTreeMap<String, String>)> {
    let text = String::from_utf8_lossy(raw);
    let mut status = None;
    let mut headers = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("HTTP/") {
            status = Some(
                line.split_whitespace()
                    .nth(1)
                    .context("curl returned an invalid HTTP status line")?
                    .parse::<u16>()
                    .context("curl returned an invalid HTTP status code")?,
            );
            headers.clear();
        } else if status.is_some()
            && let Some((name, value)) = line.split_once(':')
        {
            let key = name.trim().to_ascii_lowercase();
            if [
                "content-type",
                "etag",
                "retry-after",
                "x-request-id",
                "www-authenticate",
                "allow",
                "link",
                "location",
            ]
            .contains(&key.as_str())
            {
                headers.insert(key, value.trim().to_owned());
            }
        }
    }
    Ok((
        status.context("curl returned no HTTP response status")?,
        headers,
    ))
}

/// Choose the Credential field and format it without revealing it to MCP.
fn credential_field<'a>(record: &'a CredentialRecord, name: &str) -> Result<&'a str> {
    match name {
        "secret" => {
            if record.secret.is_empty() {
                bail!("primary secret field is empty");
            }
            Ok(record.secret.as_str())
        }
        key => {
            let value = record
                .fields
                .get(key)
                .context("credential field not found")?;
            if value.is_empty() {
                bail!("requested credential field is empty");
            }
            Ok(value.as_str())
        }
    }
}

fn forbidden_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "trailer"
            | "upgrade"
    )
}

pub fn validate_credential(record: &CredentialRecord) -> Result<()> {
    if record.name.trim().is_empty() {
        bail!("credential name cannot be blank");
    }
    if record.secret.is_empty() && !record.fields.values().any(|value| !value.is_empty()) {
        bail!("credential must have at least one non-empty secret field");
    }
    // Arbitrary non-HTTP secrets are valid records. Header restrictions are
    // optional legacy metadata and are validated only when configured.
    for h in &record.allowed_headers {
        let parsed = HeaderName::from_bytes(h.as_bytes())?;
        if forbidden_header(&parsed) {
            bail!("credential specifies a forbidden header");
        }
    }
    if !record.base_url.is_empty() {
        // Legacy origin is a fallback hint only, never a mandatory binding.
        let url = Url::parse(&record.base_url).context("invalid legacy base URL")?;
        validate_destination(&url)?;
        if url.path() != "/" || url.query().is_some() {
            bail!("legacy base URL must be an origin");
        }
    }
    // Explicit user opt-in only. An empty allowlist means ANY HTTP(S)
    // origin is accepted. No default is derived from legacy base_url.
    for origin in &record.http_policy.allowed_origins {
        let url = Url::parse(origin).context("invalid opt-in allowed_origin")?;
        validate_destination(&url)?;
        if url.path() != "/" || url.query().is_some() {
            bail!("opt-in allowed_origins must be scheme://host[:port] origins");
        }
        if record.http_policy.https_only && url.scheme() != "https" {
            bail!("https_only policy cannot allow an HTTP origin");
        }
    }
    Ok(())
}

fn validate_destination(url: &Url) -> Result<()> {
    if !matches!(url.scheme(), "https" | "http") {
        bail!("HTTP request URL must use HTTP or HTTPS");
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("HTTP destination must have a host and cannot contain URL credentials or fragments");
    }
    Ok(())
}

fn validate_request_url(record: &CredentialRecord, supplied_url: Option<&str>) -> Result<Url> {
    let url = match supplied_url {
        Some(value) => {
            let url = Url::parse(value).context("invalid HTTP request URL")?;
            validate_destination(&url)?;
            url
        }
        None => {
            if record.base_url.is_empty() {
                bail!(
                    "URL is required when executing a generic Credential; supply http_request.url"
                );
            }
            let url = Url::parse(&record.base_url).context("invalid legacy base URL")?;
            validate_destination(&url)?;
            url
        }
    };
    if record.http_policy.https_only && url.scheme() != "https" {
        bail!("this credential has an opt-in HTTPS-only policy");
    }
    if !record.http_policy.allowed_origins.is_empty() {
        let matched = record.http_policy.allowed_origins.iter().any(|allowed| {
            Url::parse(allowed).is_ok_and(|allowed| allowed.origin() == url.origin())
        });
        if !matched {
            bail!("HTTP destination is not in this credential's opt-in allowed_origins");
        }
    }
    Ok(url)
}
