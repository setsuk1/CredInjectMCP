//! Render deployment files containing Credential references. HTTP transport,
//! secret storage and native-client login remain independent of this operation.
//! A deployed plaintext file is intentionally readable by its destination
//! application: this cannot guarantee secrecy from processes with file access.
use crate::model::CredentialRecord;
use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub(crate) const MAX_TEMPLATE_BYTES: usize = 1024 * 1024;
pub(crate) const CREDENTIAL_ENCODINGS: [&str; 4] = ["raw", "json", "base64", "urlencode"];
const CREDENTIAL_FILE_PLACEHOLDER: &str = "{{credential_file}}";
const OUTPUT_FILE_PLACEHOLDER: &str = "{{output_file}}";

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialBinding {
    /// Label used in {{credential.alias.FIELD}}.
    pub alias: String,
    pub id: String,
}

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteCredentialFile {
    /// Non-secret template; or use template_path.
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub template_path: Option<String>,
    /// Output file on the Core host.
    pub output_path: String,
    pub credentials: Vec<CredentialBinding>,
    /// Replace an existing file.
    #[serde(default)]
    pub overwrite: bool,
    /// Unix mode, e.g. "0640" (default 0600).
    #[serde(default)]
    pub file_mode: Option<String>,
}

/// Run a program with a rendered credential file.
#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunWithCredentials {
    /// Non-secret template; or use template_path.
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub template_path: Option<String>,
    pub credentials: Vec<CredentialBinding>,
    /// Executable, run directly (no shell).
    pub program: String,
    /// Non-secret; {{credential_file}} is the file path.
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    /// May use {{credential_file}}.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Persist the rendered file here.
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    /// Unix mode (default 0600).
    #[serde(default)]
    pub file_mode: Option<String>,
    /// Default 120, max 600.
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    /// Store the child's output in an owned credential.
    #[serde(default)]
    pub save_output: Option<SaveDeploymentOutput>,
}

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveDeploymentOutput {
    /// Existing credential to update.
    #[serde(default)]
    pub credential_id: Option<String>,
    #[serde(default)]
    pub create: Option<CreateDeploymentCredential>,
    /// Field names the child may return.
    pub fields: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDeploymentCredential {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

pub struct DeploymentOutput {
    pub fields: Vec<(String, String)>,
    pub error: Option<&'static str>,
}

const MAX_CAPTURE_BYTES: u64 = 64 * 1024;

pub fn read_template(input: &WriteCredentialFile) -> Result<String> {
    let source = match (&input.template, &input.template_path) {
        (Some(source), None) => source.clone(),
        (None, Some(path)) => {
            let path = Path::new(path);
            let output = Path::new(&input.output_path);
            if path == output
                || (output.exists() && path.canonicalize().ok() == output.canonicalize().ok())
            {
                bail!("deployment output must differ from its non-secret template file");
            }
            let size = std::fs::metadata(path).context("cannot stat deployment template")?;
            if !size.is_file() || size.len() > MAX_TEMPLATE_BYTES as u64 {
                bail!("deployment template must be a regular file under 1 MiB");
            }
            std::fs::read_to_string(path).context("cannot read deployment template")?
        }
        _ => bail!("provide exactly one of template or template_path"),
    };
    if source.len() > MAX_TEMPLATE_BYTES {
        bail!("deployment template exceeds 1 MiB");
    }
    if source.contains('\0') {
        bail!("deployment template cannot contain NUL bytes");
    }
    Ok(source)
}

pub fn validate_bindings(input: &WriteCredentialFile) -> Result<Vec<(String, Uuid)>> {
    if input.credentials.is_empty() || input.credentials.len() > 16 {
        bail!("deployment requires 1..16 Credential bindings");
    }
    if input.output_path.is_empty() {
        bail!("deployment requires an output_path");
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut validated = Vec::new();
    for binding in &input.credentials {
        if binding.alias.is_empty()
            || !binding
                .alias
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || !seen.insert(binding.alias.clone())
        {
            bail!("deployment Credential aliases must be unique ASCII names");
        }
        validated.push((
            binding.alias.clone(),
            Uuid::parse_str(&binding.id).context("invalid deployment Credential ID")?,
        ));
    }
    Ok(validated)
}

fn credential_value<'a>(record: &'a CredentialRecord, field: &str) -> Result<&'a str> {
    let value = match field {
        "secret" => &record.secret,
        name => record
            .fields
            .get(name)
            .context("deployment Credential field not found")?,
    };
    if value.is_empty() {
        bail!("deployment Credential field is empty");
    }
    Ok(value)
}

/// Use only simple placeholder substitution. Formatting (JSON, YAML, .env,
/// shell, Compose) is defined by the Agent's template, not a custom parser.
/// :json escapes content for an already quoted JSON string; :base64
/// encodes bytes; :urlencode percent-encodes UTF-8 bytes as RFC 3986.
pub fn encode_credential_value(value: &str, encoding: &str) -> Result<String> {
    match encoding {
        "raw" => Ok(value.to_owned()),
        "json" => {
            let escaped = serde_json::to_string(value)?;
            Ok(escaped[1..escaped.len() - 1].to_owned())
        }
        "base64" => Ok(base64::engine::general_purpose::STANDARD.encode(value.as_bytes())),
        "urlencode" => {
            let mut encoded = String::with_capacity(value.len());
            for byte in value.bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                    encoded.push(byte as char);
                } else {
                    encoded.push('%');
                    encoded.push(
                        char::from_digit((byte >> 4) as u32, 16)
                            .unwrap()
                            .to_ascii_uppercase(),
                    );
                    encoded.push(
                        char::from_digit((byte & 0x0f) as u32, 16)
                            .unwrap()
                            .to_ascii_uppercase(),
                    );
                }
            }
            Ok(encoded)
        }
        _ => bail!(
            "unsupported credential placeholder encoding; allowed encodings are raw, json, base64, urlencode"
        ),
    }
}

/// Finds the next `{{credential.<spec>}}` placeholder: returns the text before
/// it, the spec between the prefix and `}}`, and the text after it.
pub(crate) fn next_credential_placeholder(text: &str) -> Result<Option<(&str, &str, &str)>> {
    let Some(start) = text.find("{{credential.") else {
        return Ok(None);
    };
    let rest = &text[start + "{{credential.".len()..];
    let end = rest
        .find("}}")
        .context("unterminated Credential placeholder")?;
    Ok(Some((&text[..start], &rest[..end], &rest[end + 2..])))
}

/// Splits a placeholder spec `<lookup>[:<encoding>]` into (lookup, encoding);
/// the encoding defaults to `raw`.
pub(crate) fn split_credential_spec(spec: &str) -> (&str, &str) {
    match spec.rsplit_once(':') {
        Some((field, encoding)) => (field, encoding),
        None => (spec, "raw"),
    }
}

pub fn render(template: &str, records: &BTreeMap<String, CredentialRecord>) -> Result<Vec<u8>> {
    let mut output = String::with_capacity(template.len());
    let mut remaining = template;
    let mut substitutions = 0usize;
    while let Some((before, spec, after)) = next_credential_placeholder(remaining)? {
        output.push_str(before);
        let (lookup, format) = split_credential_spec(spec);
        let (alias, field) = match lookup.split_once('.') {
            Some((alias, field)) => (alias, field),
            None if records.len() == 1 => {
                (records.keys().next().expect("one entry").as_str(), lookup)
            }
            None => bail!("use credential.alias.field when rendering multiple Credentials"),
        };
        let record = records
            .get(alias)
            .context("unknown deployment Credential alias")?;
        let secret = credential_value(record, field)?;
        output.push_str(&encode_credential_value(secret, format)?);
        substitutions += 1;
        remaining = after;
        if output.len() > MAX_TEMPLATE_BYTES * 4 {
            bail!("rendered deployment output exceeds 4 MiB");
        }
    }
    output.push_str(remaining);
    if substitutions == 0 {
        bail!("deployment template has no Credential placeholders");
    }
    if output.len() > MAX_TEMPLATE_BYTES * 4 {
        bail!("rendered deployment output exceeds 4 MiB");
    }
    Ok(output.into_bytes())
}

/// Validate the entirely non-secret command before resolving any Credential
/// or creating a file containing plaintext.
pub fn validate_run_command(input: &RunWithCredentials) -> Result<()> {
    if input.program.trim().is_empty() || input.program.contains('\0') {
        bail!("deployment program is missing or invalid");
    }
    if input.args.len() > 128 || input.env.len() > 64 {
        bail!("too many deployment arguments or environment entries");
    }
    let timeout = input.timeout_seconds.unwrap_or(120);
    if !(1..=600).contains(&timeout) {
        bail!("deployment timeout_seconds must be in 1..600");
    }
    let has_file_placeholder = |text: &str| text.contains(CREDENTIAL_FILE_PLACEHOLDER);
    if !input.args.iter().any(|arg| has_file_placeholder(arg))
        && !input.env.values().any(|val| has_file_placeholder(val))
    {
        bail!("deployment command must reference {{credential_file}} in args or env");
    }
    let has_output_placeholder = |text: &str| text.contains(OUTPUT_FILE_PLACEHOLDER);
    let has_output_ref = input.args.iter().any(|arg| has_output_placeholder(arg))
        || input.env.values().any(|val| has_output_placeholder(val));
    if input.save_output.is_some() != has_output_ref {
        bail!(if input.save_output.is_some() {
            "deployment command must reference {{output_file}} when save_output is set"
        } else {
            "deployment command cannot reference {{output_file}} without save_output"
        });
    }
    if let Some(save) = &input.save_output {
        if save.credential_id.is_some() == save.create.is_some()
            || save.fields.is_empty()
            || save.fields.iter().any(|field| field.trim().is_empty())
            || save
                .fields
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != save.fields.len()
        {
            bail!("invalid deployment save_output configuration");
        }
        if let Some(id) = &save.credential_id {
            Uuid::parse_str(id).context("invalid deployment Credential ID")?;
        }
    }
    for key in input.env.keys() {
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            bail!("deployment environment name must be alphanumeric or underscore");
        }
    }
    Ok(())
}

fn expand_deployment_paths(text: &str, credential_file: &str, output_file: Option<&str>) -> String {
    let mut expanded = String::with_capacity(text.len());
    let mut offset = 0;
    while offset < text.len() {
        let rest = &text[offset..];
        let replacement = if rest.starts_with(CREDENTIAL_FILE_PLACEHOLDER) {
            Some((CREDENTIAL_FILE_PLACEHOLDER, credential_file))
        } else {
            output_file
                .filter(|_| rest.starts_with(OUTPUT_FILE_PLACEHOLDER))
                .map(|path| (OUTPUT_FILE_PLACEHOLDER, path))
        };
        if let Some((placeholder, value)) = replacement {
            expanded.push_str(value);
            offset += placeholder.len();
        } else {
            let character = rest.chars().next().expect("non-empty remaining text");
            expanded.push(character);
            offset += character.len_utf8();
        }
    }
    expanded
}

const CHILD_TERMINATION_WAIT: std::time::Duration = std::time::Duration::from_millis(750);
const CLEANUP_TOTAL_BUDGET: std::time::Duration = std::time::Duration::from_millis(900);
const CLEANUP_RETRIES: usize = 4;
const CLEANUP_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(25);

struct PendingDeploymentCleanups {
    count: std::sync::Mutex<usize>,
    changed: tokio::sync::Notify,
}

static PENDING_DEPLOYMENT_CLEANUPS: std::sync::OnceLock<PendingDeploymentCleanups> =
    std::sync::OnceLock::new();

fn pending_deployment_cleanups() -> &'static PendingDeploymentCleanups {
    PENDING_DEPLOYMENT_CLEANUPS.get_or_init(|| PendingDeploymentCleanups {
        count: std::sync::Mutex::new(0),
        changed: tokio::sync::Notify::new(),
    })
}

struct DeploymentCleanupJob;

impl DeploymentCleanupJob {
    fn start() -> Self {
        let mut count = pending_deployment_cleanups()
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count += 1;
        Self
    }
}

impl Drop for DeploymentCleanupJob {
    fn drop(&mut self) {
        let pending = pending_deployment_cleanups();
        let mut count = pending
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count = count.saturating_sub(1);
        drop(count);
        pending.changed.notify_waiters();
    }
}

pub(crate) async fn wait_for_deployment_cleanups() {
    let pending = pending_deployment_cleanups();
    loop {
        let changed = pending.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if *pending
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            == 0
        {
            return;
        }
        changed.await;
    }
}

/// A deployment scratch directory whose ACL is private when created on Windows.
/// Unix keeps tempfile's existing owner-only temporary directory behavior.
struct PrivateTempDir {
    path: PathBuf,
    #[cfg(not(windows))]
    directory: Option<tempfile::TempDir>,
    cleaned: bool,
}

impl PrivateTempDir {
    fn new(prefix: &str) -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self {
                path: windows_temp::create_private_temp_dir(prefix)?,
                cleaned: false,
            })
        }
        #[cfg(not(windows))]
        {
            let directory = tempfile::Builder::new()
                .prefix(prefix)
                .tempdir()
                .context("cannot create private deployment temporary directory")?;
            Ok(Self {
                path: directory.path().to_path_buf(),
                directory: Some(directory),
                cleaned: false,
            })
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup_until(&mut self, deadline: std::time::Instant) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        remove_directory_until(&self.path, deadline).with_context(|| {
            format!(
                "cannot remove private deployment directory {}",
                self.path.display()
            )
        })?;
        #[cfg(not(windows))]
        if let Some(directory) = self.directory.take() {
            let _ = directory.keep();
        }
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let path = self.path.clone();
        // Remove first and only then release the guard: if removal fails the
        // tempfile guard stays armed and retries when it drops.
        #[cfg(not(windows))]
        let directory = self.directory.take();
        self.cleaned = true;
        run_cleanup_blocking(move || {
            // Start the deadline when the blocking worker begins. Time spent
            // queued behind unrelated blocking tasks is not cleanup time.
            let deadline = std::time::Instant::now() + CLEANUP_TOTAL_BUDGET;
            // One retry covers a transient removal failure before giving up.
            let removed =
                remove_for_drop(&path, deadline).or_else(|_| remove_for_drop(&path, deadline));
            match removed {
                Ok(()) =>
                {
                    #[cfg(not(windows))]
                    if let Some(directory) = directory {
                        let _ = directory.keep();
                    }
                }
                Err(error) => {
                    eprintln!("credinject: ephemeral deployment directory cleanup failed: {error}");
                    // The still-armed tempfile guard makes a last attempt.
                    #[cfg(not(windows))]
                    drop(directory);
                }
            }
        });
    }
}


fn remove_for_drop(path: &Path, deadline: std::time::Instant) -> std::io::Result<()> {
    remove_directory_until(path, deadline)
}

/// Owns every ephemeral path and the child process together. Tokio task abort
/// drops the guard, which transfers cleanup to a bounded blocking worker.
struct DeploymentCleanup {
    child: Option<tokio::process::Child>,
    files: Vec<PathBuf>,
    directories: Vec<PrivateTempDir>,
    cleaned: bool,
}

impl DeploymentCleanup {
    fn new(files: impl IntoIterator<Item = PathBuf>, directories: Vec<PrivateTempDir>) -> Self {
        Self {
            child: None,
            files: files.into_iter().collect(),
            directories,
            cleaned: false,
        }
    }

    fn cleanup_files_until(&mut self, deadline: std::time::Instant) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        let mut errors = Vec::new();
        let mut file_errors = Vec::new();
        for path in &self.files {
            if let Err(error) = remove_secret_file_until(path, deadline) {
                file_errors.push((path.clone(), error.to_string()));
            }
        }
        for directory in &mut self.directories {
            if let Err(error) = directory.cleanup_until(deadline) {
                errors.push(error.to_string());
            }
        }
        for (path, error) in file_errors {
            match std::fs::symlink_metadata(&path) {
                Ok(_) => errors.push(format!("cannot remove ephemeral deployment file {}: {error}", path.display())),
                Err(metadata_error) if metadata_error.kind() == std::io::ErrorKind::NotFound => {}
                Err(metadata_error) => errors.push(format!(
                    "cannot verify ephemeral deployment file {} after cleanup ({error}): {metadata_error}",
                    path.display()
                )),
            }
        }
        if errors.is_empty() {
            self.cleaned = true;
            Ok(())
        } else {
            Err(anyhow::anyhow!(errors.join("; ")))
        }
    }

    async fn cleanup_files_async(&mut self) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        let files = std::mem::take(&mut self.files);
        let directories = std::mem::take(&mut self.directories);
        self.cleaned = true;
        let pending = DeploymentCleanupJob::start();
        tokio::task::spawn_blocking(move || {
            let _pending = pending;
            let deadline = std::time::Instant::now() + CLEANUP_TOTAL_BUDGET;
            let result = cleanup_paths_until(files.clone(), directories, deadline);
            if result.is_ok() {
                return result;
            }
            // Best-effort second pass over secret files that survived the first
            // pass (for example a handle released a moment later). Each file is
            // already truncated, so this only removes the remaining entry.
            let remaining: Vec<PathBuf> = files
                .into_iter()
                .filter(|path| std::fs::symlink_metadata(path).is_ok())
                .collect();
            if remaining.is_empty() {
                return result;
            }
            std::thread::sleep(CLEANUP_RETRY_DELAY * 4);
            cleanup_paths_until(
                remaining,
                Vec::new(),
                std::time::Instant::now() + CLEANUP_TOTAL_BUDGET,
            )
        })
        .await
        .context("deployment cleanup worker failed")?
    }
}

fn cleanup_paths_until(
    files: Vec<PathBuf>,
    directories: Vec<PrivateTempDir>,
    deadline: std::time::Instant,
) -> Result<()> {
    let mut cleanup = DeploymentCleanup {
        child: None,
        files,
        directories,
        cleaned: false,
    };
    let result = cleanup.cleanup_files_until(deadline);
    // Preserve each directory's Drop fallback when explicit removal fails.
    cleanup.cleaned = true;
    result
}

fn run_cleanup_blocking(job: impl FnOnce() + Send + 'static) {
    let pending = DeploymentCleanupJob::start();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(move || {
            let _pending = pending;
            job();
        }));
    } else {
        let _pending = pending;
        job();
    }
}

impl Drop for DeploymentCleanup {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let child = self.child.take();
        let files = std::mem::take(&mut self.files);
        let directories = std::mem::take(&mut self.directories);
        self.cleaned = true;
        run_cleanup_blocking(move || {
            let deadline = std::time::Instant::now() + CLEANUP_TOTAL_BUDGET;
            if let Some(mut child) = child
                && let Err(error) = terminate_child_blocking(&mut child, deadline)
            {
                eprintln!(
                    "credinject: deployment child termination during cleanup failed: {error:#}"
                );
                truncate_secret_files_best_effort(&files);
                if let Err(cleanup_error) = cleanup_paths_until(files, directories, deadline) {
                    eprintln!(
                        "credinject: best-effort deployment cleanup failed; plaintext paths may remain: {cleanup_error:#}"
                    );
                }
                return;
            }
            if let Err(error) = cleanup_paths_until(files, directories, deadline) {
                eprintln!("credinject: ephemeral deployment file cleanup failed: {error:#}");
            }
        });
    }
}

fn truncate_secret_files_best_effort(files: &[PathBuf]) {
    for path in files {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_file() => {
                if let Err(error) = truncate_regular_file_without_following_symlinks(path) {
                    eprintln!(
                        "credinject: cannot no-follow truncate ephemeral deployment file {}: {error}",
                        path.display()
                    );
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                eprintln!(
                    "credinject: cannot inspect ephemeral deployment file {} before cleanup: {error}",
                    path.display()
                );
            }
        }
    }
}

fn remove_secret_file_until(path: &Path, deadline: std::time::Instant) -> Result<()> {
    match remove_file_with_retry(path, deadline) {
        Ok(()) => Ok(()),
        Err(remove_error) => {
            let truncate_error = match std::fs::symlink_metadata(path) {
                Ok(metadata) if metadata.file_type().is_file() => {
                    truncate_regular_file_without_following_symlinks(path).err()
                }
                Ok(_) => Some(std::io::Error::other(
                    "ephemeral path is not a regular file",
                )),
                Err(error) => Some(error),
            };
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(unlink_error) => match std::fs::symlink_metadata(path) {
                    Err(metadata_error)
                        if metadata_error.kind() == std::io::ErrorKind::NotFound =>
                    {
                        Ok(())
                    }
                    metadata_result => {
                        let truncate_detail = match truncate_error {
                            Some(error) => format!("no-follow truncation failed ({error})"),
                            None => "no-follow truncation succeeded".to_owned(),
                        };
                        let metadata_detail = match metadata_result {
                            Ok(_) => "path remains after cleanup".to_owned(),
                            Err(error) => format!("path status is unknown ({error})"),
                        };
                        Err(anyhow::anyhow!(
                            "cannot remove ephemeral deployment file {} ({remove_error}); final unlink failed ({unlink_error}); {truncate_detail}; {metadata_detail}",
                            path.display()
                        ))
                    }
                },
            }
        }
    }
}

fn truncate_regular_file_without_following_symlinks(path: &Path) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(std::io::Error::other(
            "ephemeral path is not a regular file",
        ));
    }
    file.set_len(0)
}

fn remove_file_with_retry(path: &Path, deadline: std::time::Instant) -> std::io::Result<()> {
    for attempt in 0..=CLEANUP_RETRIES {
        if std::time::Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "deployment cleanup time budget expired",
            ));
        }
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) if attempt < CLEANUP_RETRIES && is_sharing_violation(&error) => {
                sleep_for_retry(deadline);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn remove_directory_until(path: &Path, deadline: std::time::Instant) -> std::io::Result<()> {
    for attempt in 0..=CLEANUP_RETRIES {
        if std::time::Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "deployment cleanup time budget expired",
            ));
        }
        match std::fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) if attempt < CLEANUP_RETRIES && is_sharing_violation(&error) => {
                sleep_for_retry(deadline);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn sleep_for_retry(deadline: std::time::Instant) {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if !remaining.is_zero() {
        std::thread::sleep(CLEANUP_RETRY_DELAY.min(remaining));
    }
}

fn is_sharing_violation(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(error.raw_os_error(), Some(32 | 33))
    }
    #[cfg(not(windows))]
    {
        let _ = error;
        false
    }
}

async fn terminate_child_async(child: &mut tokio::process::Child) -> Result<()> {
    let kill_error = child.start_kill().err();
    match tokio::time::timeout(CHILD_TERMINATION_WAIT, child.wait()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(error).context("cannot wait for terminated deployment command"),
        Err(_) => match kill_error {
            Some(error) => Err(error).context("cannot terminate deployment command"),
            None => Err(anyhow::anyhow!(
                "deployment command did not exit within the bounded cleanup wait"
            )),
        },
    }
}

fn terminate_child_blocking(
    child: &mut tokio::process::Child,
    cleanup_deadline: std::time::Instant,
) -> Result<()> {
    let kill_error = child.start_kill().err();
    let deadline = (std::time::Instant::now() + CHILD_TERMINATION_WAIT).min(cleanup_deadline);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if std::time::Instant::now() < deadline => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                std::thread::sleep(std::time::Duration::from_millis(10).min(remaining));
            }
            Ok(None) => {
                return match kill_error {
                    Some(error) => {
                        Err(error).context("cannot terminate deployment command during cleanup")
                    }
                    None => Err(anyhow::anyhow!(
                        "deployment command did not exit within the bounded cleanup wait"
                    )),
                };
            }
            Err(error) => {
                return Err(error).context("cannot wait for deployment command during cleanup");
            }
        }
    }
}

#[cfg(windows)]
mod windows_temp {
    use anyhow::{Context, Result, bail};
    use std::{ffi::c_void, io, os::windows::ffi::OsStrExt, path::PathBuf, ptr};

    type Bool = i32;
    type Handle = *mut c_void;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: i32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const SYSTEM_SID: &str = "S-1-5-18";

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        security_descriptor: *mut c_void,
        inherit_handle: Bool,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }



    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> Bool;
        fn CreateDirectoryW(
            path: *const u16,
            security_attributes: *const SecurityAttributes,
        ) -> Bool;
        fn LocalFree(memory: Handle) -> Handle;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: Handle, desired_access: u32, token: *mut Handle) -> Bool;
        fn GetTokenInformation(
            token: Handle,
            information_class: i32,
            information: *mut c_void,
            information_length: u32,
            return_length: *mut u32,
        ) -> Bool;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> Bool;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_descriptor: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            descriptor_size: *mut u32,
        ) -> Bool;
    }

    struct HandleGuard(Handle);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    struct LocalGuard(Handle);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn sid_string(sid: *mut c_void) -> io::Result<String> {
        let mut text = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = LocalGuard(text.cast());
        let mut length = 0;
        unsafe {
            while *text.add(length) != 0 {
                length += 1;
            }
            String::from_utf16(std::slice::from_raw_parts(text, length))
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        }
    }

    fn current_user_sid() -> io::Result<String> {
        let mut raw_token = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _token = HandleGuard(raw_token);
        let mut required = 0;
        unsafe {
            GetTokenInformation(raw_token, TOKEN_USER, ptr::null_mut(), 0, &mut required);
        }
        if required == 0
            && io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER)
        {
            return Err(io::Error::last_os_error());
        }
        let words = (required as usize).div_ceil(std::mem::size_of::<u64>());
        let mut storage = vec![0_u64; words];
        if unsafe {
            GetTokenInformation(
                raw_token,
                TOKEN_USER,
                storage.as_mut_ptr().cast(),
                required,
                &mut required,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let token_user = unsafe { &*(storage.as_ptr().cast::<TokenUser>()) };
        sid_string(token_user.user.sid)
    }

    fn security_descriptor() -> Result<LocalGuard> {
        let user_sid = current_user_sid().context("cannot identify current Windows user")?;
        // The protected DACL removes inherited ACEs. OI/CI explicitly carry
        // the same two principals to files and directories created underneath.
        let sddl = if user_sid == SYSTEM_SID {
            format!("D:P(A;OICI;FA;;;{SYSTEM_SID})")
        } else {
            format!("D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;{SYSTEM_SID})")
        };
        let sddl_wide = sddl
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let mut descriptor = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SECURITY_DESCRIPTOR_REVISION,
                &mut descriptor,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("cannot build private Windows DACL");
        }
        Ok(LocalGuard(descriptor))
    }

    pub(super) fn create_private_temp_dir(prefix: &str) -> Result<PathBuf> {
        let parent = std::env::temp_dir();
        let descriptor = security_descriptor()?;
        let attributes = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: descriptor.0,
            inherit_handle: 0,
        };
        for _ in 0..8 {
            let path = parent.join(format!("{prefix}{}", uuid::Uuid::new_v4()));
            let path_wide = wide(path.as_os_str());
            if unsafe { CreateDirectoryW(path_wide.as_ptr(), &attributes) } != 0 {
                return Ok(path);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error).with_context(|| {
                    format!("cannot create private directory {}", path.display())
                });
            }
        }
        bail!("cannot allocate a unique private deployment directory")
    }


}

/// Execute the existing deployment command with an ephemeral secret file.
/// No stdout/stderr is forwarded to the Agent: external tools can print
/// secrets in diagnostic logs even when CredInject itself would not.
pub async fn run_with_credentials(
    input: &RunWithCredentials,
    bytes: &[u8],
) -> Result<(serde_json::Value, Option<DeploymentOutput>)> {
    run_with_credentials_inner(input, bytes, true).await
}

// The Unix shutdown regression disables Tokio's automatic kill-on-drop so it
// verifies that DeploymentCleanup performs the child termination explicitly.
async fn run_with_credentials_inner(
    input: &RunWithCredentials,
    bytes: &[u8],
    kill_on_drop: bool,
) -> Result<(serde_json::Value, Option<DeploymentOutput>)> {
    use std::process::Stdio;
    use tokio::process::Command;
    validate_run_command(input)?;
    let timeout = input.timeout_seconds.unwrap_or(120);
    let temporary = if input.output_path.is_none() {
        Some(
            PrivateTempDir::new("credinject-execute-")
                .context("cannot create private deployment staging directory")?,
        )
    } else {
        None
    };
    let file = match &input.output_path {
        Some(path) => PathBuf::from(path),
        None => temporary
            .as_ref()
            .expect("temporary output")
            .path()
            .join("config"),
    };
    let capture_temporary = if input.save_output.is_some() {
        Some(
            PrivateTempDir::new("credinject-capture-")
                .context("cannot create private deployment output directory")?,
        )
    } else {
        None
    };
    let capture_file = capture_temporary
        .as_ref()
        .map(|dir| dir.path().join("output.json"));
    let mut cleanup_files = Vec::new();
    if input.output_path.is_none() {
        cleanup_files.push(file.clone());
    }
    cleanup_files.extend(capture_file.iter().cloned());
    let directories = temporary.into_iter().chain(capture_temporary).collect();
    let mut cleanup = DeploymentCleanup::new(cleanup_files, directories);
    if let Some(path) = &capture_file {
        std::fs::File::create(path).context("cannot create private deployment output file")?;
    }
    let storage = WriteCredentialFile {
        template: None,
        template_path: None,
        output_path: file.to_string_lossy().into_owned(),
        credentials: Vec::new(),
        overwrite: input.overwrite,
        file_mode: input.file_mode.clone(),
    };
    write_output(&storage, bytes)?;

    // The deployed child may run with a different cwd. Always substitute an
    // absolute path even if the Agent supplied a relative persistent output.
    let file_path = if file.is_absolute() {
        file.to_string_lossy().into_owned()
    } else {
        std::env::current_dir()?
            .join(&file)
            .to_string_lossy()
            .into_owned()
    };
    let output_path = capture_file.as_ref().map(|path| {
        if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir().unwrap_or_default().join(path)
        }
    });
    let output_file_path = output_path
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned());
    let args: Vec<String> = input
        .args
        .iter()
        .map(|arg| expand_deployment_paths(arg, &file_path, output_file_path.as_deref()))
        .collect();
    let env: BTreeMap<String, String> = input
        .env
        .iter()
        .map(|(key, value)| {
            (
                key.clone(),
                expand_deployment_paths(value, &file_path, output_file_path.as_deref()),
            )
        })
        .collect();
    let mut command = Command::new(&input.program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if kill_on_drop {
        command.kill_on_drop(true);
    }
    for key in ["SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE", "SOPS_AGE_KEY_CMD"] {
        command.env_remove(key);
    }
    command.envs(env);
    if let Some(cwd) = &input.cwd {
        command.current_dir(cwd);
    }
    let child = command.spawn().context("cannot start deployment command")?;
    cleanup.child = Some(child);
    let started = tokio::time::Instant::now();
    let (ok, exit_code, timed_out) = match tokio::time::timeout(
        std::time::Duration::from_secs(timeout),
        cleanup.child.as_mut().expect("spawned child").wait(),
    )
    .await
    {
        Ok(Ok(status)) => (status.success(), status.code(), false),
        Ok(Err(error)) => {
            if let Some(child) = cleanup.child.as_mut() {
                let _ = terminate_child_async(child).await;
            }
            return Err(error).context("deployment command wait failed");
        }
        Err(_) => {
            terminate_child_async(cleanup.child.as_mut().expect("spawned child"))
                .await
                .context("cannot terminate timed-out deployment command")?;
            (false, None, true)
        }
    };
    let captured = capture_file
        .as_ref()
        .map(|path| read_deployment_output(path, input.save_output.as_ref().expect("save output")));
    // The command already ran and its output (if any) is captured. A cleanup
    // failure must not turn that into an error for the caller: log it and
    // return the result. Files that could not be removed were truncated by
    // remove_secret_file_until, and directory guards retry on drop.
    if let Err(error) = cleanup.cleanup_files_async().await {
        eprintln!(
            "credinject: ephemeral deployment cleanup incomplete after the command ran (result kept): {error:#}"
        );
    }
    Ok((
        serde_json::json!({
            "operation": "run_with_credentials",
            "ok": ok,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "elapsed_ms": started.elapsed().as_millis() as u64,
            "secret_file_removed": input.output_path.is_none(),
            "plaintext_file_persisted": input.output_path.is_some(),
            "output_suppressed": true
        }),
        captured,
    ))
}

fn read_deployment_output(path: &Path, config: &SaveDeploymentOutput) -> DeploymentOutput {
    let invalid = |reason| DeploymentOutput {
        fields: Vec::new(),
        error: Some(reason),
    };
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => metadata,
        _ => return invalid("deployment output file is missing or not a regular file"),
    };
    if metadata.len() > MAX_CAPTURE_BYTES {
        return invalid("deployment output exceeds 64 KiB");
    }
    let bytes = match std::fs::File::open(path).and_then(|file| {
        let mut bytes = Vec::with_capacity(MAX_CAPTURE_BYTES as usize + 1);
        file.take(MAX_CAPTURE_BYTES + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    }) {
        Ok(bytes) if bytes.len() as u64 <= MAX_CAPTURE_BYTES => bytes,
        _ => return invalid("deployment output could not be read"),
    };
    let parsed: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => return invalid("deployment output is not valid declared JSON fields"),
    };
    let Some(object) = parsed.as_object() else {
        return invalid("deployment output is not valid declared JSON fields");
    };
    if object.iter().any(|(key, value)| {
        !config.fields.contains(key) || !value.as_str().is_some_and(|s| !s.is_empty())
    }) {
        return invalid("deployment output is not valid declared JSON fields");
    }
    if object.is_empty() {
        return invalid("deployment output is not valid declared JSON fields");
    }
    DeploymentOutput {
        fields: object
            .iter()
            .map(|(key, value)| (key.clone(), value.as_str().unwrap().to_owned()))
            .collect(),
        error: None,
    }
}

pub fn write_output(input: &WriteCredentialFile, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_TEMPLATE_BYTES * 4 {
        bail!("rendered deployment output exceeds 4 MiB");
    }
    let destination = PathBuf::from(&input.output_path);
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        bail!("deployment output directory must exist");
    }
    if destination.exists() && !input.overwrite {
        bail!("deployment output exists; set overwrite=true to replace it");
    }
    if let Ok(metadata) = std::fs::symlink_metadata(&destination)
        && !metadata.file_type().is_file()
    {
        bail!("deployment output must be a regular file");
    }
    let mut staged = tempfile::Builder::new()
        .prefix(".credinject-deploy-")
        .tempfile_in(parent)
        .context("cannot create deployment output staging file")?;
    staged
        .write_all(bytes)
        .context("cannot stage deployment output")?;
    staged
        .as_file()
        .sync_all()
        .context("cannot sync deployment output")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match input.file_mode.as_deref() {
            None => 0o600,
            Some(text)
                if text.len() == 4
                    && text.starts_with('0')
                    && text.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) =>
            {
                u32::from_str_radix(text, 8).context("invalid deployment file_mode")?
            }
            Some(_) => bail!("file_mode must be an octal string such as 0600 or 0640"),
        };
        staged
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(windows)]
    if input.file_mode.is_some() {
        bail!("file_mode is Unix-only; configure Windows ACLs on the destination directory");
    }
    if input.overwrite {
        staged
            .persist(&destination)
            .context("cannot replace deployment output")?;
    } else {
        // Unix: tempfile's persist_noclobber uses link(); owner rule forbids
        // hard links. Create the destination exclusively, then apply the staged
        // file's mode. Windows: persist_noclobber is a no-replace rename.
        #[cfg(unix)]
        {
            crate::store::create_new_with_bytes(&destination, bytes)
                .context("deployment output already exists")?;
            std::fs::set_permissions(&destination, staged.as_file().metadata()?.permissions())?;
        }
        #[cfg(not(unix))]
        staged
            .persist_noclobber(&destination)
            .context("deployment output already exists")?;
    }
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

