use crate::model::{CredentialDescription, CredentialRecord, CredentialSummary};
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};
use uuid::Uuid;





pub(crate) const MAX_ENCRYPTED_BYTES: usize = 8 * 1024 * 1024;
const MAX_STATE_BYTES: usize = 32 * 1024 * 1024;
const MAX_STATE_ENCRYPTED_BYTES: usize = 64 * 1024 * 1024;
const SOPS_TIMEOUT: Duration = Duration::from_secs(30);
/// Fixed agent-visible text when durable coordination state cannot be locked/accessed.
pub const STATE_UNAVAILABLE_MESSAGE: &str =
    "credential state is temporarily unavailable; retry later";
/// Bounded lock wait deadline (exceeds SOPS_TIMEOUT = 30 s).
pub const STATE_LOCK_DEFAULT_TIMEOUT: Duration = Duration::from_secs(35);
pub(crate) const STATE_INITIALIZED_SENTINEL: &[u8] = b"credinject-state-initialized\n";

/// Error returned when acquiring [`StateLock`] exceeds its bounded wait deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateUnavailableError;

impl std::fmt::Display for StateUnavailableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(STATE_UNAVAILABLE_MESSAGE)
    }
}

impl std::error::Error for StateUnavailableError {}

/// Advisory OS file lock over a persistent lockfile (such as `<state_store>/daemon.lock`).
///
/// Acquires shared or exclusive locks per transaction using `std::fs::File::try_lock*`
/// with bounded async jittered waiting (`5..=25 ms`) up to `wait_timeout` (default `35 s`).
/// Never deletes or truncates the underlying lockfile.
#[derive(Clone, Debug)]
pub struct StateLock {
    path: PathBuf,
    wait_timeout: Duration,
}

#[allow(dead_code)]
impl StateLock {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            wait_timeout: STATE_LOCK_DEFAULT_TIMEOUT,
        }
    }

    pub fn for_state_store(root: &Path) -> Self {
        Self::new(root.join("daemon.lock"))
    }

    pub fn with_timeout(path: impl Into<PathBuf>, wait_timeout: Duration) -> Self {
        Self {
            path: path.into(),
            wait_timeout,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn wait_timeout(&self) -> Duration {
        self.wait_timeout
    }

    pub async fn lock_shared(&self) -> Result<SharedLockGuard> {
        let file = self.acquire(false).await?;
        Ok(SharedLockGuard { file })
    }

    pub async fn lock_exclusive(&self) -> Result<ExclusiveLockGuard> {
        let file = self.acquire(true).await?;
        Ok(ExclusiveLockGuard { file })
    }

    async fn acquire(&self, exclusive: bool) -> Result<std::fs::File> {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && !meta.file_type().is_file()
        {
            bail!("daemon state lock must be a regular file");
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&self.path)
            .context("cannot open daemon state lock")?;
        if !file.metadata()?.file_type().is_file() {
            bail!("daemon state lock must be a regular file");
        }
        let deadline = tokio::time::Instant::now() + self.wait_timeout;
        loop {
            let attempt = if exclusive {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            match attempt {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::WouldBlock) => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(anyhow::Error::new(StateUnavailableError));
                    }
                    tokio::time::sleep(lock_retry_jitter().min(remaining)).await;
                }
                Err(std::fs::TryLockError::Error(error)) => {
                    return Err(error).context("cannot lock state lock file");
                }
            }
        }
    }
}

fn lock_retry_jitter() -> Duration {
    let millis = 5 + u64::from(Uuid::new_v4().as_bytes()[0] % 21);
    Duration::from_millis(millis)
}

/// Guard holding a shared OS advisory file lock until dropped.
pub struct SharedLockGuard {
    file: std::fs::File,
}

#[allow(dead_code)]
impl SharedLockGuard {
    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.file.metadata()?.len() == 0)
    }
}

impl Drop for SharedLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Guard holding an exclusive OS advisory file lock until dropped.
pub struct ExclusiveLockGuard {
    file: std::fs::File,
}

#[allow(dead_code)]
impl ExclusiveLockGuard {
    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.file.metadata()?.len() == 0)
    }

    pub fn mark_initialized(&mut self) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        if self.file.metadata()?.len() == 0 {
            self.file.seek(SeekFrom::Start(0))?;
            self.file.write_all(STATE_INITIALIZED_SENTINEL)?;
            self.file.sync_all()?;
        }
        Ok(())
    }
}

impl Drop for ExclusiveLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
// SOPS codes.FileHasNotBeenModified from sops/cmd/sops/codes/codes.go.
const SOPS_FILE_HAS_NOT_BEEN_MODIFIED: i32 = 200;

fn sops_edit_was_unchanged(code: Option<i32>) -> bool {
    code == Some(SOPS_FILE_HAS_NOT_BEEN_MODIFIED)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EditOutcome {
    Updated,
    Unchanged,
}

fn sops_edit_failure_message(code: Option<i32>) -> String {
    match code {
        Some(code) => format!(
            "SOPS edit exited with code {code}; review the SOPS/editor output above; original credential unchanged"
        ),
        None => "SOPS edit terminated without an exit code; review the SOPS/editor output above; original credential unchanged".to_owned(),
    }
}

#[async_trait]
pub trait CredentialStore: Send + Sync {
    async fn list(&self) -> Result<Vec<CredentialSummary>>;
    /// Metadata-only backend API. Daemon authorization uses a single resolved
    /// snapshot instead, so describe is retained for other backend clients.
    #[allow(dead_code)]
    async fn describe(&self, id: Uuid) -> Result<CredentialDescription>;
    /// Internal-only: never register as an MCP tool.
    async fn resolve(&self, id: Uuid) -> Result<CredentialRecord>;
}

/// Returns the key file that the trusted configuration names for a store now.
/// `None` when the configuration cannot be read or names no key.
pub(crate) type KeyResolver = Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>;

#[derive(Clone)]
pub struct SopsFileStore {
    root: PathBuf,
    /// Shared by every clone of this store, so a reloaded key reaches all of them.
    key_file: Arc<StdMutex<Option<PathBuf>>>,
    key_resolver: Option<KeyResolver>,
}

impl SopsFileStore {
    pub fn new(root: PathBuf, key_file: Option<PathBuf>) -> Self {
        Self {
            root,
            key_file: Arc::new(StdMutex::new(key_file)),
            key_resolver: None,
        }
    }

    /// Lets a failed SOPS decrypt re-read the key file from the configuration.
    pub(crate) fn with_key_resolver(mut self, resolver: KeyResolver) -> Self {
        self.key_resolver = Some(resolver);
        self
    }

    fn current_key_file(&self) -> Option<PathBuf> {
        self.key_file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Called after a SOPS call that used `failed` as its key has failed. Switches
    /// to the key the configuration now names. Returns true when the call may be
    /// retried with a different key, false when the original error stands.
    fn refresh_key_after_failure(&self, failed: Option<&PathBuf>) -> bool {
        let Some(resolver) = &self.key_resolver else {
            return false;
        };
        let mut current = self
            .key_file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if current.as_ref() != failed {
            // Another call already switched keys while this one was running.
            return true;
        }
        let Some(fresh) = resolver() else {
            return false;
        };
        if current.as_ref() == Some(&fresh) {
            return false;
        }
        let old = current
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_default();
        eprintln!(
            "credinject: reloaded key_file from daemon.json: {old} -> {}",
            fresh.display()
        );
        *current = Some(fresh);
        true
    }

    /// Key location for messages only; never reads or prints key material.
    pub(crate) fn key_description(&self) -> String {
        match self.current_key_file() {
            Some(path) => path.display().to_string(),
            None => "(from SOPS_AGE_KEY_FILE or SOPS_AGE_KEY)".to_owned(),
        }
    }

    /// Decryptable credentials plus the count of stored records this key cannot open.
    pub(crate) async fn list_checked(&self) -> Result<(Vec<CredentialSummary>, usize)> {
        let mut reader = fs::read_dir(self.root.join("credentials")).await?;
        let mut records = Vec::new();
        let mut undecryptable = 0;
        while let Some(entry) = reader.next_entry().await? {
            if !entry.file_type().await?.is_file() {
                continue;
            }
            let Some(stem) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".json"))
                .map(str::to_owned)
            else {
                continue;
            };
            let Ok(id) = Uuid::parse_str(&stem) else {
                continue;
            };
            match self.resolve(id).await {
                Ok(record) => records.push(record.summary()),
                Err(_) => undecryptable += 1,
            }
        }
        records.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok((records, undecryptable))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path_for(&self, id: Uuid) -> PathBuf {
        self.root.join("credentials").join(format!("{id}.json"))
    }

    pub async fn initialize(&self, recipients: &[String]) -> Result<()> {
        if recipients.is_empty() {
            bail!("at least one age recipient is required");
        }
        for recipient in recipients {
            validate_recipient(recipient)?;
        }
        fs::create_dir_all(self.root.join("credentials")).await?;
        let file = self.root.join(".recipients");
        let text = format!("{}\n", recipients.join("\n"));
        // Publish the complete public recipient list in one synchronous
        // atomic step. Cancelling an asynchronous create/write sequence can
        // otherwise leave an empty file that prevents initialization retries.
        publish_ciphertext(&file, text.as_bytes(), false).with_context(|| {
            format!(
                "store already initialized, or cannot write {}",
                file.display()
            )
        })?;
        Ok(())
    }

    pub(crate) async fn recipients(&self) -> Result<Vec<String>> {
        let bytes = read_bounded_file(&self.root.join(".recipients"), 64 * 1024)
            .await
            .context("store not initialized: run `credinject init --recipient <age-public-key>`")?;
        parse_recipients(&bytes)
    }

    pub(crate) fn recipients_sync(&self) -> Result<Vec<String>> {
        let bytes = read_bounded_file_sync(&self.root.join(".recipients"), 64 * 1024)
            .context("store not initialized: run `credinject init --recipient <age-public-key>`")?;
        parse_recipients(&bytes)
    }

    /// Each child gets its own empty creation config. With an explicit age
    /// identity, also prevent SOPS from loading the user's default keys.txt.
    /// SOPS 3.11 loads that default even when SOPS_AGE_KEY_FILE is specified.
    fn build_sops_std_command(&self) -> Result<(std::process::Command, tempfile::TempDir)> {
        let sandbox = tempfile::Builder::new()
            .prefix("credinject-sops-")
            .tempdir()?;
        let config = sandbox.path().join("sops.yaml");
        std::fs::write(&config, b"{}\n")?;
        let mut cmd = std::process::Command::new(crate::tools::program("sops"));
        cmd.arg("--config").arg(config);
        // These would otherwise supplement the recipients selected by us.
        for name in [
            "SOPS_AGE_RECIPIENTS",
            "SOPS_PGP_FP",
            "SOPS_KMS_ARN",
            "SOPS_KMS_CONTEXT",
            "SOPS_GCP_KMS_IDS",
            "SOPS_AZURE_KEYVAULT_URLS",
            "SOPS_VAULT_URIS",
            "SOPS_CONFIG",
        ] {
            cmd.env_remove(name);
        }
        if let Some(path) = self.current_key_file() {
            cmd.env_remove("SOPS_AGE_KEY")
                .env_remove("SOPS_AGE_KEY_FILE")
                .env_remove("SOPS_AGE_KEY_CMD")
                .env_remove("SOPS_AGE_SSH_PRIVATE_KEY_FILE")
                .env_remove("SOPS_AGE_SSH_PRIVATE_KEY_CMD")
                .env("SOPS_AGE_KEY_FILE", path)
                .env("XDG_CONFIG_HOME", sandbox.path());
            #[cfg(windows)]
            {
                cmd.env("APPDATA", sandbox.path());
            }
        }
        Ok((cmd, sandbox))
    }

    fn scoped_sops(&self) -> Result<(Command, tempfile::TempDir)> {
        let (std_cmd, sandbox) = self.build_sops_std_command()?;
        let mut cmd = Command::from(std_cmd);
        cmd.kill_on_drop(true);
        Ok((cmd, sandbox))
    }

    fn run_sops_sync(&self, args: &[&str], input: &[u8], output_limit: usize) -> Result<Vec<u8>> {
        use std::io::Read;
        let (mut command, _sandbox) = self.build_sops_std_command()?;
        let mut child = command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context(
                "cannot start sops (looked up next to credinject or on PATH): install SOPS and make sure sops is on PATH",
            )?;
        let mut stdin = child.stdin.take().context("cannot open SOPS stdin")?;
        let stdout = child.stdout.take().context("cannot open SOPS stdout")?;
        let deadline = std::time::Instant::now() + SOPS_TIMEOUT;
        std::thread::scope(|scope| {
            let writer = scope.spawn(move || -> Result<()> {
                stdin.write_all(input).context("SOPS input failed")?;
                stdin.flush().context("SOPS input failed")?;
                drop(stdin);
                Ok(())
            });
            let reader = scope.spawn(move || -> Result<Vec<u8>> {
                let mut bytes = Vec::new();
                stdout
                    .take(output_limit as u64 + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > output_limit {
                    bail!("SOPS output exceeds size limit");
                }
                Ok(bytes)
            });
            let status = loop {
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("SOPS operation timed out after 30 seconds");
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            writer
                .join()
                .map_err(|_| anyhow::anyhow!("SOPS writer panicked"))??;
            let bytes = reader
                .join()
                .map_err(|_| anyhow::anyhow!("SOPS reader panicked"))??;
            if !status.success() || bytes.is_empty() {
                bail!("SOPS operation failed for the configured identity or recipients");
            }
            Ok(bytes)
        })
    }

    pub(crate) fn encrypt_state_bytes_sync(
        &self,
        filename: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        validate_state_filename(filename)?;
        let recipients = self.recipients_sync()?;
        if plaintext.len() > MAX_STATE_BYTES {
            bail!("state exceeds 32 MiB");
        }
        let recipients = recipients.join(",");
        let encrypted = self.run_sops_sync(
            &[
                "encrypt",
                "--age",
                &recipients,
                "--input-type",
                "json",
                "--output-type",
                "json",
                "--encrypted-regex",
                ".*",
                "--filename-override",
                filename,
            ],
            plaintext,
            MAX_STATE_ENCRYPTED_BYTES,
        )?;
        validate_native_age_document(&encrypted)?;
        Ok(encrypted)
    }

    pub(crate) fn decrypt_state_bytes_sync(&self, encrypted: &[u8]) -> Result<Vec<u8>> {
        if encrypted.len() > MAX_STATE_ENCRYPTED_BYTES {
            bail!("encrypted state exceeds size limit");
        }
        validate_native_age_document(encrypted)?;
        let args = ["decrypt", "--input-type", "json", "--output-type", "json"];
        let used = self.current_key_file();
        match self.run_sops_sync(&args, encrypted, MAX_STATE_BYTES) {
            Err(_) if self.refresh_key_after_failure(used.as_ref()) => {
                self.run_sops_sync(&args, encrypted, MAX_STATE_BYTES)
            }
            result => result,
        }
    }

    async fn run_sops(&self, args: &[&str], input: &[u8], output_limit: usize) -> Result<Vec<u8>> {
        let (mut command, _sandbox) = self.scoped_sops()?;
        let mut child = command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context(
                "cannot start sops (looked up next to credinject or on PATH): install SOPS and make sure sops is on PATH",
            )?;
        let mut stdin = child.stdin.take().context("cannot open SOPS stdin")?;
        let stdout = child.stdout.take().context("cannot open SOPS stdout")?;
        let work = async {
            let writer = async {
                stdin.write_all(input).await.context("SOPS input failed")?;
                stdin.shutdown().await.context("SOPS input failed")?;
                drop(stdin);
                Ok::<(), anyhow::Error>(())
            };
            let reader = async {
                let mut bytes = Vec::new();
                stdout
                    .take(output_limit as u64 + 1)
                    .read_to_end(&mut bytes)
                    .await?;
                if bytes.len() > output_limit {
                    bail!("SOPS output exceeds size limit");
                }
                Ok::<Vec<u8>, anyhow::Error>(bytes)
            };
            let waiter = async { Ok::<_, anyhow::Error>(child.wait().await?) };
            let (_, bytes, status) = tokio::try_join!(writer, reader, waiter)?;
            if !status.success() || bytes.is_empty() {
                bail!("SOPS operation failed for the configured identity or recipients");
            }
            Ok(bytes)
        };
        tokio::time::timeout(SOPS_TIMEOUT, work)
            .await
            .context("SOPS operation timed out after 30 seconds")?
    }

    async fn encrypt_json(
        &self,
        plaintext: &[u8],
        recipients: &[String],
        name: &str,
        limit: usize,
    ) -> Result<Vec<u8>> {
        if recipients.is_empty() {
            bail!("at least one age recipient is required");
        }
        for recipient in recipients {
            validate_recipient(recipient)?;
        }
        let recipients = recipients.join(",");
        let encrypted = self
            .run_sops(
                &[
                    "encrypt",
                    "--age",
                    &recipients,
                    "--input-type",
                    "json",
                    "--output-type",
                    "json",
                    "--encrypted-regex",
                    ".*",
                    "--filename-override",
                    name,
                ],
                plaintext,
                limit,
            )
            .await?;
        validate_native_age_document(&encrypted)?;
        Ok(encrypted)
    }

    async fn decrypt_json(&self, encrypted: &[u8], limit: usize) -> Result<Vec<u8>> {
        validate_native_age_document(encrypted)?;
        let args = ["decrypt", "--input-type", "json", "--output-type", "json"];
        let used = self.current_key_file();
        match self.run_sops(&args, encrypted, limit).await {
            Err(_) if self.refresh_key_after_failure(used.as_ref()) => {
                self.run_sops(&args, encrypted, limit).await
            }
            result => result,
        }
    }

    pub async fn add(
        &self,
        record: &CredentialRecord,
        override_recipients: &[String],
    ) -> Result<()> {
        let recipients = if override_recipients.is_empty() {
            self.recipients().await?
        } else {
            override_recipients.to_vec()
        };
        crate::http::validate_credential(record)?;
        let plaintext = serde_json::to_vec_pretty(record)?;
        if plaintext.len() > MAX_ENCRYPTED_BYTES {
            bail!("credential is too large");
        }
        let encrypted = self
            .encrypt_json(
                &plaintext,
                &recipients,
                &format!("credentials/{}.json", record.id),
                MAX_ENCRYPTED_BYTES,
            )
            .await?;
        publish_ciphertext(&self.path_for(record.id), &encrypted, false)?;
        Ok(())
    }

    /// Replace an existing Credential with a verified record while preserving
    /// the original document's age recipients. Never expand access by using
    /// the Store's current default recipient list during an update.
    pub async fn replace_record(&self, expected: &[u8], record: &CredentialRecord) -> Result<()> {
        let document = validate_native_age_document(expected)?;
        self.validate_bundle(record.id, expected).await?;
        crate::http::validate_credential(record)?;
        let recipients: Vec<String> = document["sops"]["age"]
            .as_array()
            .context("missing original age recipients")?
            .iter()
            .map(|entry| {
                entry["recipient"]
                    .as_str()
                    .map(str::to_owned)
                    .context("invalid original age recipient")
            })
            .collect::<Result<Vec<_>>>()?;
        let plaintext = serde_json::to_vec_pretty(record)?;
        if plaintext.len() > MAX_ENCRYPTED_BYTES {
            bail!("credential is too large");
        }
        let encrypted = self
            .encrypt_json(
                &plaintext,
                &recipients,
                &format!("credentials/{}.json", record.id),
                MAX_ENCRYPTED_BYTES,
            )
            .await?;
        let target = self.path_for(record.id);
        // Keep comparison and publication in one synchronous operation so
        // cancellation cannot interrupt between these filesystem steps.
        let current = read_bounded_file_sync(&target, MAX_ENCRYPTED_BYTES)?;
        if current != expected {
            bail!("credential changed while updating; refusing to overwrite a concurrent edit");
        }
        publish_ciphertext(&target, &encrypted, true)?;
        Ok(())
    }

    /// `editor` is passed to SOPS as SOPS_EDITOR for this child process only.
    pub async fn edit(&self, id: Uuid, editor: &str) -> Result<EditOutcome> {
        // Trusted management CLI only. The editor sees its normal SOPS
        // temporary plaintext; this function only stages encrypted data.
        let path = self.path_for(id);
        let original = self.ciphertext(id).await?;
        let (_, noncanonical_approval) =
            self.validate_bundle_with_diagnostics(id, &original).await?;
        if noncanonical_approval {
            eprintln!(
                "Warning: this credential has a non-canonical approval value; CredInject is enforcing the stricter approval policy. Review the approval field while editing."
            );
        }
        let parent = path.parent().context("credential path has no parent")?;
        let mut staged = tempfile::Builder::new()
            .prefix(".credinject-edit-")
            .suffix(".json")
            .tempfile_in(parent)?;
        staged.write_all(&original)?;
        staged.as_file().sync_all()?;
        let staged = staged.into_temp_path();
        let (mut command, _sandbox) = self.scoped_sops()?;
        let status = command
            .arg("edit")
            .arg(&staged)
            .env("SOPS_EDITOR", editor)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .await
            .context(
                "cannot start sops (looked up next to credinject or on PATH): install SOPS and make sure sops is on PATH",
            )?;
        if !status.success() {
            if sops_edit_was_unchanged(status.code()) {
                return Ok(EditOutcome::Unchanged);
            }
            bail!("{}", sops_edit_failure_message(status.code()));
        }
        let edited = read_bounded_file(&staged, MAX_ENCRYPTED_BYTES).await?;
        self.validate_bundle(id, &edited)
            .await
            .context("edited credential invalid; original unchanged")?;
        if self.ciphertext(id).await? != original {
            bail!("credential changed while editing; refusing to overwrite concurrent update");
        }
        staged
            .persist(&path)
            .context("cannot commit edited credential")?;
        sync_directory(parent)?;
        Ok(EditOutcome::Updated)
    }

    /// Encrypt the already-validated snapshot, so authorization and transfer
    /// use exactly the same credential even if its file later changes.
    pub async fn encrypt_record_for_recipient(
        &self,
        record: &CredentialRecord,
        recipient: &str,
    ) -> Result<Vec<u8>> {
        crate::http::validate_credential(record)?;
        let plaintext = serde_json::to_vec(record)?;
        if plaintext.len() > MAX_ENCRYPTED_BYTES {
            bail!("credential is too large");
        }
        self.encrypt_json(
            &plaintext,
            &[recipient.to_owned()],
            &format!("credentials/{}.json", record.id),
            MAX_ENCRYPTED_BYTES,
        )
        .await
    }

    pub async fn encrypt_record_for(&self, id: Uuid, recipient: &str) -> Result<Vec<u8>> {
        let record = self.resolve(id).await?;
        self.encrypt_record_for_recipient(&record, recipient).await
    }

    /// Export encrypted material only; this does not change logical ownership.
    pub async fn prepare_handoff(
        &self,
        id: Uuid,
        recipient: &str,
        output_path: &Path,
    ) -> Result<()> {
        let encrypted = self.encrypt_record_for(id, recipient).await?;
        publish_ciphertext(output_path, &encrypted, false)
    }

    pub async fn verify_handoff(&self, id: Uuid, bundle: &Path) -> Result<()> {
        let bytes = read_bounded_file(bundle, MAX_ENCRYPTED_BYTES).await?;
        self.validate_bundle(id, &bytes).await?;
        Ok(())
    }

    pub async fn receive_handoff(&self, id: Uuid, bundle: &Path) -> Result<()> {
        let bytes = read_bounded_file(bundle, MAX_ENCRYPTED_BYTES).await?;
        self.import_bundle(id, &bytes).await
    }

    pub async fn ciphertext(&self, id: Uuid) -> Result<Vec<u8>> {
        read_bounded_file(&self.path_for(id), MAX_ENCRYPTED_BYTES)
            .await
            .context("credential unavailable")
    }

    /// Verify the exact bounded ciphertext in memory, without installing it.
    pub async fn validate_bundle(&self, id: Uuid, encrypted: &[u8]) -> Result<CredentialRecord> {
        self.validate_bundle_with_diagnostics(id, encrypted)
            .await
            .map(|(record, _)| record)
    }

    async fn validate_bundle_with_diagnostics(
        &self,
        id: Uuid,
        encrypted: &[u8],
    ) -> Result<(CredentialRecord, bool)> {
        self.decrypt_bundle(encrypted, Some(id)).await
    }

    /// The single credential inside a handoff file, decrypted with this Store's key.
    /// Used to show the file's credential in a numbered list; nothing is written.
    pub async fn handoff_record(&self, bundle: &Path) -> Result<CredentialRecord> {
        let bytes = read_bounded_file(bundle, MAX_ENCRYPTED_BYTES).await?;
        Ok(self.decrypt_bundle(&bytes, None).await?.0)
    }

    /// Checks and decrypts a bundle. `expected` pins the ID (the filename a
    /// bundle must carry); `None` accepts whichever credential the bundle holds.
    async fn decrypt_bundle(
        &self,
        encrypted: &[u8],
        expected: Option<Uuid>,
    ) -> Result<(CredentialRecord, bool)> {
        if encrypted.len() > MAX_ENCRYPTED_BYTES {
            bail!("encrypted credential exceeds 8 MiB");
        }
        let document = validate_native_age_document(encrypted)?;
        // The primary secret may be absent/empty when an Agent stores named
        // account fields such as username + password. Every non-empty value
        // must be encrypted in the SOPS document, and at least one value must
        // be present. Older single-secret documents remain readable.
        let mut has_encrypted = false;
        if let Some(secret) = document.get("secret").and_then(serde_json::Value::as_str)
            && !secret.is_empty()
        {
            if !secret.starts_with("ENC[AES256_GCM,") {
                bail!("credential secret must be encrypted by SOPS");
            }
            has_encrypted = true;
        }
        if let Some(fields) = document.get("fields") {
            let fields = fields
                .as_object()
                .context("credential fields must be an object")?;
            for value in fields.values() {
                let value = value
                    .as_str()
                    .context("credential field must be a string")?;
                if !value.is_empty() {
                    if !value.starts_with("ENC[AES256_GCM,") {
                        bail!("credential field must be encrypted by SOPS");
                    }
                    has_encrypted = true;
                }
            }
        }
        if !has_encrypted {
            bail!("credential has no encrypted value");
        }
        let plaintext = self.decrypt_json(encrypted, MAX_ENCRYPTED_BYTES).await?;
        let document: serde_json::Value = serde_json::from_slice(&plaintext)
            .context("decrypted credential has invalid format")?;
        let noncanonical_approval = has_noncanonical_every_use_approval(&document);
        let record: CredentialRecord =
            serde_json::from_value(document).context("decrypted credential has invalid format")?;
        if expected.is_some_and(|id| record.id != id) {
            bail!("credential ID does not match filename");
        }
        crate::http::validate_credential(&record)?;
        Ok((record, noncanonical_approval))
    }

    /// Publication is atomic and refuses existing IDs. Call only after the
    /// authoritative daemon has durably committed ownership to this identity.
    pub async fn import_bundle(&self, id: Uuid, encrypted: &[u8]) -> Result<()> {
        self.recipients().await?;
        self.validate_bundle(id, encrypted).await?;
        publish_ciphertext(&self.path_for(id), encrypted, false)
    }

    /// Remove precisely the old snapshot. Quarantine first so a concurrent
    /// replacement cannot be deleted after a comparison. On mismatch, restore
    /// without overwriting another writer; retain quarantine if restoration
    /// cannot be performed safely.
    pub async fn remove_if_matches(&self, id: Uuid, expected: &[u8]) -> Result<()> {
        // Keep the bounded filesystem mutation in a single poll. Tokio's
        // fs operations continue on a worker after their future is cancelled;
        // yielding between quarantine and restore would hide a newer file.
        let path = self.path_for(id);
        let parent = path.parent().context("credential path has no parent")?;
        let staged = tempfile::Builder::new()
            .prefix(".credinject-retired-")
            .suffix(".json")
            .tempfile_in(parent)?;
        let (file, quarantine) = staged.keep()?;
        drop(file);
        if let Err(error) = std::fs::rename(&path, &quarantine) {
            let _ = std::fs::remove_file(&quarantine);
            return Err(error.into());
        }
        let quarantined = read_bounded_file_sync(&quarantine, MAX_ENCRYPTED_BYTES);
        let matches = quarantined
            .as_ref()
            .map(|bytes| bytes == expected)
            .unwrap_or(false);
        if !matches {
            // Restore without link() and without clobbering: create_new writes
            // the quarantined bytes back only if nothing has taken `path`.
            // Otherwise (or if the quarantine could not be read) keep it.
            let restored = match &quarantined {
                Ok(bytes) => create_new_with_bytes(&path, bytes).is_ok(),
                Err(_) => false,
            };
            if !restored {
                bail!(
                    "credential changed; encrypted replacement retained at {}",
                    quarantine.display()
                );
            }
            std::fs::remove_file(&quarantine)?;
            sync_directory(parent)?;
            bail!("credential changed; current value was preserved");
        }
        std::fs::remove_file(&quarantine)?;
        sync_directory(parent)?;
        if std::fs::symlink_metadata(&path).is_ok() {
            bail!("credential replaced during removal; replacement was preserved");
        }
        Ok(())
    }

    pub(crate) async fn read_state_ciphertext(&self, filename: &str) -> Result<Option<Vec<u8>>> {
        validate_state_filename(filename)?;
        self.recipients().await?;
        let path = self.root.join(filename);
        match fs::symlink_metadata(&path).await {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let encrypted = read_bounded_file(&path, MAX_STATE_ENCRYPTED_BYTES).await?;
        Ok(Some(encrypted))
    }

    pub(crate) async fn decrypt_state_json<T: DeserializeOwned>(
        &self,
        encrypted: &[u8],
    ) -> Result<T> {
        let plaintext = self.decrypt_json(encrypted, MAX_STATE_BYTES).await?;
        serde_json::from_slice(&plaintext).context("encrypted state has invalid JSON")
    }

    pub(crate) async fn encrypt_and_publish_state_json<T: Serialize>(
        &self,
        filename: &str,
        value: &T,
    ) -> Result<Vec<u8>> {
        validate_state_filename(filename)?;
        let path = self.root.join(filename);
        match fs::symlink_metadata(&path).await {
            Ok(metadata) if !metadata.file_type().is_file() => {
                bail!("state must be a regular file")
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        let recipients = self.recipients().await?;
        let plaintext = serde_json::to_vec(value)?;
        if plaintext.len() > MAX_STATE_BYTES {
            bail!("state exceeds 32 MiB");
        }
        let encrypted = self
            .encrypt_json(&plaintext, &recipients, filename, MAX_STATE_ENCRYPTED_BYTES)
            .await?;
        publish_ciphertext(&path, &encrypted, true)?;
        Ok(encrypted)
    }

    /// State filenames are internal simple names, never paths supplied by a
    /// peer. The daemon holds the single-writer policy lock around mutations.
    pub async fn load_encrypted_json<T: DeserializeOwned>(
        &self,
        filename: &str,
    ) -> Result<Option<T>> {
        let Some(encrypted) = self.read_state_ciphertext(filename).await? else {
            return Ok(None);
        };
        Ok(Some(self.decrypt_state_json(&encrypted).await?))
    }

    pub async fn save_encrypted_json<T: Serialize>(&self, filename: &str, value: &T) -> Result<()> {
        self.encrypt_and_publish_state_json(filename, value).await?;
        Ok(())
    }
}

fn has_noncanonical_every_use_approval(document: &serde_json::Value) -> bool {
    let Some(approval) = document.get("approval") else {
        return false;
    };
    let prompt_is_valid = approval
        .as_object()
        .is_some_and(|object| match object.get("prompt") {
            None => true,
            Some(serde_json::Value::String(value)) => matches!(value.as_str(), "dialog" | "uac"),
            Some(_) => false,
        });
    if !prompt_is_valid {
        return true;
    }
    let is_valid_window = approval.as_object().is_some_and(|object| {
        object
            .keys()
            .all(|field| matches!(field.as_str(), "mode" | "minutes" | "prompt"))
            && object.get("mode").and_then(serde_json::Value::as_str) == Some("window")
            && object
                .get("minutes")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|minutes| (1..=1440).contains(&minutes))
    });
    let is_canonical_every_use = approval.as_object().is_some_and(|object| {
        object.get("mode").and_then(serde_json::Value::as_str) == Some("every_use")
            && object
                .keys()
                .all(|key| matches!(key.as_str(), "mode" | "prompt"))
    });
    !is_valid_window && !is_canonical_every_use
}

fn parse_recipients(bytes: &[u8]) -> Result<Vec<String>> {
    let text = std::str::from_utf8(bytes).context("invalid store recipients")?;
    let recipients: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect();
    if recipients.is_empty() {
        bail!("the store has no recipients");
    }
    for r in &recipients {
        validate_recipient(r)?;
    }
    Ok(recipients)
}

fn validate_state_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || !name.ends_with(".json")
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        bail!("invalid internal state filename");
    }
    Ok(())
}

pub(crate) fn validate_recipient(recipient: &str) -> Result<()> {
    // Native age X25519 Bech32 recipients only; plugin/SSH identities have
    // different key discovery and are outside this backend's contract.
    if !recipient.starts_with("age1")
        || recipient.len() != 62
        || !recipient
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        bail!("invalid age public recipient: expected a native age1... key");
    }
    Ok(())
}

fn validate_native_age_document(encrypted: &[u8]) -> Result<serde_json::Value> {
    let document: serde_json::Value =
        serde_json::from_slice(encrypted).context("invalid encrypted JSON")?;
    let metadata = document
        .get("sops")
        .and_then(serde_json::Value::as_object)
        .context("missing SOPS metadata")?;
    let recipients = metadata
        .get("age")
        .and_then(serde_json::Value::as_array)
        .context("missing age recipients")?;
    if recipients.is_empty() {
        bail!("SOPS document has no age recipients");
    }
    for recipient in recipients {
        validate_recipient(
            recipient
                .get("recipient")
                .and_then(serde_json::Value::as_str)
                .context("invalid age recipient metadata")?,
        )?;
    }
    for name in [
        "kms",
        "gcp_kms",
        "azure_kv",
        "hc_vault",
        "pgp",
        "key_groups",
    ] {
        if let Some(value) = metadata.get(name)
            && !value.is_null()
            && !value.as_array().is_some_and(Vec::is_empty)
        {
            bail!("only native age SOPS recipients are supported");
        }
    }
    Ok(document)
}

async fn read_bounded_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).await?;
    if !metadata.file_type().is_file() || metadata.len() > limit as u64 {
        bail!("input must be a regular file within the size limit");
    }
    let file = fs::File::open(path).await?;
    if !file.metadata().await?.is_file() {
        bail!("input must be a regular file");
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes).await?;
    if bytes.len() > limit {
        bail!("input exceeds size limit");
    }
    Ok(bytes)
}

fn read_bounded_file_sync(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() > limit as u64 {
        bail!("input must be a regular file within the size limit");
    }
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        bail!("input must be a regular file");
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        bail!("input exceeds size limit");
    }
    Ok(bytes)
}

fn publish_ciphertext(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = tempfile::Builder::new()
        .prefix(".credinject-write-")
        .suffix(".json")
        .tempfile_in(parent)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    if replace {
        staged
            .persist(path)
            .context("cannot atomically commit encrypted state")?;
    } else {
        // tempfile's persist_noclobber uses link() on Unix. Owner rule: no hard
        // links, so create the destination exclusively instead.
        create_new_with_bytes(path, bytes)
            .context("encrypted destination already exists or cannot be committed")?;
    }
    sync_directory(parent)
}

/// Create `path` with exactly `bytes`, failing with `AlreadyExists` if it is
/// present. Uses `create_new` (O_EXCL / CREATE_NEW) and never link(), so no
/// hard link is created. The file is `0600` on Unix. A failed write removes
/// the partial file it created.
pub(crate) fn create_new_with_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    if result.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    result
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[async_trait]
impl CredentialStore for SopsFileStore {
    async fn list(&self) -> Result<Vec<CredentialSummary>> {
        Ok(self.list_checked().await?.0)
    }

    async fn describe(&self, id: Uuid) -> Result<CredentialDescription> {
        Ok(self.resolve(id).await?.description())
    }

    async fn resolve(&self, id: Uuid) -> Result<CredentialRecord> {
        let encrypted = self.ciphertext(id).await?;
        self.validate_bundle(id, &encrypted).await
    }
}

