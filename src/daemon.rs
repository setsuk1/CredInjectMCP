//! In-process credential core.
use crate::{
    approval::{ApprovalGate, ApprovalOp, ApprovalTicket, FileApprovalStateStore, StateCodec},
    auth_store::{CoordinationStore, CoordinationStoreExt, SopsCoordinationStore},
    coordination::CoordinationState,
    http::HttpExecutor,
    operation_supervisor::OperationSupervisor,
    process_backend::{ProcessBackend, ProcessBackendConfig},
    store::{CredentialStore, ExclusiveLockGuard, KeyResolver, SopsFileStore, StateLock},
};
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write as StdWrite,
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use uuid::Uuid;

#[path = "daemon_ops.rs"]
mod operations;
pub(crate) const UNAVAILABLE_GENERIC: &str = "credential unavailable or not authorized; if another identity owns it, its owner can grant it to the requesting identity with manage_credential grant";

fn default_daemon_id() -> String {
    "local".into()
}

/// SOPS source rule, shared by the daemon and `migrate-store`: an identity has
/// a SOPS store when it sets `store`, or when it has no backend and a
/// top-level shared store is configured. A backend alone is backend-only.
pub(crate) fn has_sops_source(
    store_set: bool,
    has_backend: bool,
    shared_store_configured: bool,
) -> bool {
    store_set || (!has_backend && shared_store_configured)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    #[serde(default = "default_daemon_id")]
    pub daemon_id: String,
    pub identities: BTreeMap<String, IdentityConfig>,
    /// Bootstrap only. Persisted ownership is authoritative after first use.
    #[serde(default)]
    pub owners: BTreeMap<Uuid, String>,
    /// Shared SOPS store and its one age key. A SOPS identity that omits
    /// `store` or `key_file` uses these.
    #[serde(default)]
    pub store: Option<PathBuf>,
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    pub state_store: Option<StoreConfig>,
    #[serde(default)]
    pub approval: ApprovalConfig,
}

fn default_approval_timeout_seconds() -> u64 {
    90
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalConfig {
    #[serde(default = "default_approval_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Optional approval helper path override; trusted daemon config only.
    #[serde(default)]
    pub helper: Option<PathBuf>,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            timeout_seconds: default_approval_timeout_seconds(),
            helper: None,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    pub store: PathBuf,
    pub key_file: Option<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    #[serde(default)]
    pub store: PathBuf,
    /// Optional external process backend for this identity. It may be combined
    /// with a SOPS store on the same identity; items are routed by where they live.
    pub backend: Option<ProcessBackendConfig>,
    pub key_file: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
    pub recipient: Option<String>,
    #[serde(default)]
    pub allow_transfers: bool,
}
impl DaemonConfig {
    pub fn resolve_paths(&mut self, base: &Path) -> Result<()> {
        let base = if base.is_absolute() {
            base.to_owned()
        } else {
            std::env::current_dir()?.join(base)
        };
        fn resolve(path: &mut PathBuf, base: &Path) {
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
        // A bare program name (no path separator) is looked up like the other
        // helpers: next to `credinject`, then PATH. Anything with a separator is
        // resolved against the config folder as before.
        fn resolve_command(command: &mut PathBuf, base: &Path) {
            let bare_name = {
                let mut parts = command.components();
                match (parts.next(), parts.next()) {
                    (Some(std::path::Component::Normal(name)), None) => {
                        name.to_str().map(str::to_owned)
                    }
                    _ => None,
                }
            };
            match bare_name {
                Some(name) => *command = crate::tools::program(&name),
                None => resolve(command, base),
            }
        }
        if let Some(path) = &mut self.store {
            resolve(path, &base);
        }
        if let Some(path) = &mut self.key_file {
            resolve(path, &base);
        }
        // An empty store means "use the shared store" when one is configured.
        let shared_store_configured = self.store.is_some();
        for item in self.identities.values_mut() {
            if let Some(backend) = &mut item.backend {
                resolve_command(&mut backend.command, &base);
            }
            // A SOPS source exists when `store` is set, or when there is no
            // backend and a top-level store is configured (shared store).
            let has_store_path = !item.store.as_os_str().is_empty();
            if (has_store_path || item.backend.is_none())
                && (has_store_path || !shared_store_configured)
            {
                resolve(&mut item.store, &base);
            }
            for path in [&mut item.key_file, &mut item.ca_file]
                .into_iter()
                .flatten()
            {
                resolve(path, &base);
            }
        }
        if let Some(state) = &mut self.state_store {
            resolve(&mut state.store, &base);
            if let Some(path) = &mut state.key_file {
                resolve(path, &base);
            }
        }
        if let Some(path) = &mut self.approval.helper {
            resolve(path, &base);
        }
        Ok(())
    }
}
/// Canonical (store directory, key file) pair. Two SOPS identities with the
/// same pair share one store: a transfer between them is a state-only switch.
type StoreKey = (PathBuf, PathBuf);

/// Key file an identity's SOPS store uses: its own `key_file`, or the shared one
/// when the identity is a SOPS identity. Mirrors `from_config`.
fn identity_key_file(
    top_store: Option<&Path>,
    top_key: Option<&Path>,
    item: &IdentityConfig,
) -> Option<PathBuf> {
    let has_sops = has_sops_source(
        !item.store.as_os_str().is_empty(),
        item.backend.is_some(),
        top_store.is_some(),
    );
    if !has_sops {
        return None;
    }
    item.key_file
        .clone()
        .or_else(|| top_key.map(Path::to_path_buf))
}

/// Which key of the trusted configuration a SOPS store uses.
#[derive(Clone)]
enum KeyRole {
    Identity(String),
    StateStore,
}

/// The key file that the configuration at `path` names for `role` right now.
/// Re-reads and re-resolves the file exactly as startup does.
fn configured_key_file(path: &Path, role: &KeyRole) -> Option<PathBuf> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut config: DaemonConfig = serde_json::from_str(&text).ok()?;
    config
        .resolve_paths(path.parent().unwrap_or_else(|| Path::new(".")))
        .ok()?;
    match role {
        KeyRole::Identity(name) => {
            let item = config.identities.get(name)?;
            identity_key_file(config.store.as_deref(), config.key_file.as_deref(), item)
        }
        KeyRole::StateStore => config.state_store.and_then(|state| state.key_file),
    }
}

fn key_resolver(path: PathBuf, role: KeyRole) -> KeyResolver {
    Arc::new(move || configured_key_file(&path, &role))
}

fn canonical_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Where a credential lives for one identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// The identity's SOPS/age store.
    Local,
    /// The identity's external backend (OpenBao or another process backend).
    Backend,
}

impl Source {
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Source::Local => "local",
            Source::Backend => "backend",
        }
    }
}

/// Fixed text for a UUID that exists in both sources. The list fails closed.
pub(crate) const DUPLICATE_SOURCE: &str = "credential UUID exists in both the local store and the backend; refusing to use it until one copy is removed";

/// Merged credential listing of one identity.
pub(crate) struct MergedList {
    pub(crate) items: Vec<crate::model::CredentialSummary>,
    /// Sources that could not be listed (currently only `backend`).
    pub(crate) unavailable_sources: Vec<&'static str>,
}

struct IdentityRuntime {
    /// SOPS store. Only used when `has_sops`; backend-only identities keep an
    /// empty placeholder that is never read.
    store: SopsFileStore,
    has_sops: bool,
    backend: Option<ProcessBackend>,
    http: HttpExecutor,
    recipient: Option<String>,
    allow_transfers: bool,
    /// Canonical store and key of a SOPS identity; `None` for external backends.
    store_key: Option<StoreKey>,
    /// True when this identity uses the top-level shared store. Ownership then
    /// comes only from durable state and is never inferred from decryptability.
    shared_mode: bool,
}
impl IdentityRuntime {
    /// Local SOPS items. Empty for an identity without a SOPS source.
    async fn local_list(&self) -> Result<Vec<crate::model::CredentialSummary>> {
        if self.has_sops {
            self.store.list().await
        } else {
            Ok(Vec::new())
        }
    }
    /// Local decrypt-and-resolve, used only by SOPS ownership bookkeeping.
    async fn local_resolve(&self, id: Uuid) -> Result<crate::model::CredentialRecord> {
        if !self.has_sops {
            bail!(UNAVAILABLE_GENERIC);
        }
        self.store.resolve(id).await
    }
    /// Whether a SOPS ciphertext file for `id` exists in the local store.
    async fn local_has(&self, id: Uuid) -> Result<bool> {
        if !self.has_sops {
            return Ok(false);
        }
        Ok(tokio::fs::try_exists(self.store.path_for(id)).await?)
    }
    /// Where `id` lives for this identity. A local ciphertext wins. Otherwise
    /// the item is a backend item when the identity's own backend lists it.
    /// A UUID in both sources fails closed whenever the backend can be listed.
    async fn source_of(&self, id: Uuid) -> Result<Option<Source>> {
        if self.local_has(id).await? {
            if let Some(external) = &self.backend
                && let Ok(remote) = external.list().await
                && remote.iter().any(|item| item.id == id)
            {
                bail!(DUPLICATE_SOURCE);
            }
            return Ok(Some(Source::Local));
        }
        match &self.backend {
            Some(external) => {
                let remote = external.list().await?;
                Ok(remote
                    .iter()
                    .any(|item| item.id == id)
                    .then_some(Source::Backend))
            }
            None => Ok(None),
        }
    }
    /// Merged listing. Backend items are tagged. An unreachable backend is
    /// reported in `unavailable_sources`; local items are still returned.
    async fn list(&self) -> Result<MergedList> {
        let mut items = self.local_list().await?;
        let mut unavailable_sources = Vec::new();
        if let Some(external) = &self.backend {
            match external.list().await {
                Ok(remote) => {
                    for mut item in remote {
                        if items.iter().any(|local| local.id == item.id) {
                            bail!(DUPLICATE_SOURCE);
                        }
                        item.source = Some(Source::Backend.tag().into());
                        items.push(item);
                    }
                }
                Err(_) => unavailable_sources.push(Source::Backend.tag()),
            }
        }
        Ok(MergedList {
            items,
            unavailable_sources,
        })
    }
    async fn resolve(&self, id: Uuid) -> Result<crate::model::CredentialRecord> {
        if let Some(external) = &self.backend
            && !self.local_has(id).await?
        {
            return external.resolve(id).await;
        }
        self.store.resolve(id).await
    }
}

struct InMemoryCoordinationStore {
    daemon_id: String,
    state: Mutex<CoordinationState>,
}

impl InMemoryCoordinationStore {
    fn new(daemon_id: impl Into<String>) -> Self {
        let daemon_id = daemon_id.into();
        Self {
            state: Mutex::new(CoordinationState::new(daemon_id.clone())),
            daemon_id,
        }
    }
}

#[async_trait]
impl CoordinationStore for InMemoryCoordinationStore {
    async fn load(&self) -> Result<CoordinationState> {
        Ok(self.state.lock().await.clone())
    }

    async fn update_if_changed(
        &self,
        mutate: &mut (dyn for<'a> FnMut(&'a mut CoordinationState) -> Result<bool> + Send),
    ) -> Result<CoordinationState> {
        let mut current = self.state.lock().await;
        let mut next = current.clone();
        if !mutate(&mut next)? {
            return Ok(current.clone());
        }
        next.revision = next
            .revision
            .checked_add(1)
            .context("coordination state revision overflow")?;
        next.check(&self.daemon_id)?;
        *current = next.clone();
        Ok(next)
    }
}

pub struct DaemonState {
    daemon_id: String,
    identities: BTreeMap<String, IdentityRuntime>,
    pub(crate) coordination: Arc<dyn CoordinationStore>,
    state_store: Option<SopsFileStore>,
    active_operations: OperationSupervisor,
    diagnostics: StdMutex<Option<Arc<DiagnosticLog>>>,
    approval: ApprovalGate,
}

const LOG_ROTATE_BYTES: u64 = 10 * 1024 * 1024;
const LOG_LOCK_TIMEOUT: Duration = Duration::from_secs(35);

struct LockedLogTarget {
    path: PathBuf,
    lock_path: PathBuf,
    in_process: StdMutex<()>,
}

/// Timestamped daemon diagnostics. Log messages are deliberately limited to
/// fixed lifecycle text and operation names, so request data cannot leak.
pub(crate) struct DiagnosticLog {
    target: Option<LockedLogTarget>,
}

impl DiagnosticLog {
    pub(crate) fn open(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self { target: None });
        };
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).context("cannot create daemon log directory")?;
        }
        let lock_path = appended_suffix(path, ".lock");
        let _lock = acquire_log_lock(&lock_path)?;
        rotate_if_oversized(path)?;
        let _file = open_append_log(path, true)?;
        Ok(Self {
            target: Some(LockedLogTarget {
                path: path.to_path_buf(),
                lock_path,
                in_process: StdMutex::new(()),
            }),
        })
    }

    pub(crate) fn record(&self, level: &str, message: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let line = format!(
            "timestamp={}.{:03} level={} {}",
            now.as_secs(),
            now.subsec_millis(),
            level,
            message
        );
        eprintln!("{line}");
        if let Some(target) = &self.target
            && let Ok(_guard) = target.in_process.lock()
            && let Ok(_lock) = acquire_log_lock(&target.lock_path)
            && let Ok(rotated) = rotate_if_oversized(&target.path)
            && let Ok(mut file) = open_append_log(&target.path, rotated)
        {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}

fn acquire_log_lock(lock_path: &Path) -> Result<std::fs::File> {
    if let Ok(meta) = std::fs::symlink_metadata(lock_path)
        && !meta.file_type().is_file()
    {
        bail!("daemon log lock must be a regular file");
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(lock_path)
        .context("cannot open daemon log lock")?;
    let deadline = std::time::Instant::now() + LOG_LOCK_TIMEOUT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    bail!("daemon log lock timed out");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(error).context("cannot lock daemon log lock");
            }
        }
    }
}

fn rotate_if_oversized(path: &Path) -> Result<bool> {
    let backup = appended_suffix(path, ".1");
    if std::fs::metadata(path).is_ok_and(|metadata| metadata.len() > LOG_ROTATE_BYTES) {
        if backup.exists() {
            std::fs::remove_file(&backup)
                .context("cannot remove the previous daemon log rotation")?;
        }
        std::fs::rename(path, &backup).context("cannot rotate the daemon log file")?;
        return Ok(true);
    }
    Ok(false)
}

fn open_append_log(path: &Path, enforce_permissions: bool) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).context("cannot open daemon log file")?;
    #[cfg(unix)]
    if enforce_permissions {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .context("cannot restrict daemon log file permissions")?;
    }
    #[cfg(not(unix))]
    let _ = enforce_permissions;
    Ok(file)
}

fn appended_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut result = path.as_os_str().to_owned();
    result.push(suffix);
    result.into()
}

impl DaemonState {
    pub fn from_single_with_ca(
        name: &str,
        store: PathBuf,
        key_file: Option<PathBuf>,
        ca_file: Option<&Path>,
    ) -> Result<Self> {
        valid_identity(name)?;
        Ok(Self {
            daemon_id: "local".into(),
            identities: [(
                name.into(),
                IdentityRuntime {
                    store: SopsFileStore::new(store, key_file),
                    has_sops: true,
                    backend: None,
                    http: HttpExecutor::with_ca_file(ca_file)?,
                    recipient: None,
                    allow_transfers: false,
                    store_key: None,
                    shared_mode: false,
                },
            )]
            .into(),
            coordination: Arc::new(InMemoryCoordinationStore::new("local")),
            state_store: None,
            active_operations: OperationSupervisor::default(),
            diagnostics: StdMutex::new(None),
            approval: ApprovalGate::new(default_approval_timeout_seconds(), None),
        })
    }
    /// `config_path` is the trusted file `config` was read from. When given, a
    /// SOPS decrypt failure re-reads it so a renamed key file is picked up.
    pub async fn from_config_at(
        config: DaemonConfig,
        config_path: Option<PathBuf>,
    ) -> Result<Self> {
        let config_path = config_path.map(|path| std::path::absolute(&path).unwrap_or(path));
        valid_identity(&config.daemon_id)?;
        if config.identities.is_empty() {
            bail!("daemon must define at least one identity");
        }
        if !(10..=120).contains(&config.approval.timeout_seconds) {
            bail!("approval.timeout_seconds must be in the range 10..=120");
        }
        let approval_timeout_seconds = config.approval.timeout_seconds;
        let approval_helper = config.approval.helper.clone();
        let durable = config.state_store.is_some();
        let isolated = config.identities.len() > 1;
        let shared_key: Option<StoreKey> = match (&config.store, &config.key_file) {
            (Some(store), Some(key)) => Some((canonical_path(store), canonical_path(key))),
            _ => None,
        };
        let mut identities = BTreeMap::new();
        for (name, item) in config.identities {
            valid_identity(&name)?;
            // SOPS source rule: an explicit `store` on this identity, or no
            // backend plus a top-level shared store. A backend alone is backend-only.
            let has_sops = has_sops_source(
                !item.store.as_os_str().is_empty(),
                item.backend.is_some(),
                config.store.is_some(),
            );
            // SOPS sources inherit the shared store and key, per field.
            let key_file = item.key_file.clone().or_else(|| {
                if has_sops {
                    config.key_file.clone()
                } else {
                    None
                }
            });
            let store_path = if has_sops && item.store.as_os_str().is_empty() {
                config.store.clone().unwrap_or_default()
            } else {
                item.store
            };
            let store_key: Option<StoreKey> = match &key_file {
                Some(key) if has_sops && !store_path.as_os_str().is_empty() => {
                    Some((canonical_path(&store_path), canonical_path(key)))
                }
                _ => None,
            };
            let shared_mode = store_key.is_some() && store_key == shared_key;
            if has_sops && (isolated || durable) && key_file.is_none() {
                bail!("configured SOPS identities require an explicit key_file");
            }
            if !has_sops && item.allow_transfers {
                bail!("allow_transfers requires a SOPS store on this identity");
            }
            if !has_sops && item.recipient.is_some() {
                bail!("recipient requires a SOPS store on this identity");
            }
            if has_sops && store_path.as_os_str().is_empty() {
                bail!("SOPS identity requires a store directory");
            }
            if !has_sops && item.backend.is_none() {
                bail!("identity needs a SOPS store or a backend");
            }
            // A shared-store identity is paired by its store and key, not by a recipient.
            if item.allow_transfers && item.recipient.is_none() && !shared_mode {
                bail!("incoming transfers require a recipient public key");
            }
            let mut store = SopsFileStore::new(store_path, key_file);
            if let Some(path) = config_path.as_ref().filter(|_| has_sops) {
                store = store
                    .with_key_resolver(key_resolver(path.clone(), KeyRole::Identity(name.clone())));
            }
            identities.insert(
                name,
                IdentityRuntime {
                    store,
                    has_sops,
                    backend: item.backend.map(ProcessBackend::new),
                    http: HttpExecutor::with_ca_file(item.ca_file.as_deref())?,
                    recipient: item.recipient,
                    allow_transfers: item.allow_transfers,
                    store_key,
                    shared_mode,
                },
            );
        }
        for owner in config.owners.values() {
            if !identities.contains_key(owner) {
                bail!("configured credential owner must be a local identity");
            }
        }
        // Backend items are never owned in state. An owners entry is skipped
        // when its owner has no local copy and the owner's backend lists the
        // UUID, or cannot be listed right now (never guess from a partial listing).
        let mut backend_owner_skips: BTreeSet<Uuid> = BTreeSet::new();
        for (id, owner) in &config.owners {
            let Some(runtime) = identities.get(owner) else {
                continue;
            };
            let Some(external) = &runtime.backend else {
                continue;
            };
            if runtime.local_has(*id).await? {
                continue;
            }
            let plainly_missing = matches!(
                external.list().await,
                Ok(items) if !items.iter().any(|item| item.id == *id)
            );
            if !plainly_missing {
                backend_owner_skips.insert(*id);
            }
        }
        let (state_store, coordination, approval): (
            Option<SopsFileStore>,
            Arc<dyn CoordinationStore>,
            ApprovalGate,
        ) = if let Some(item) = config.state_store {
            if item.key_file.is_none() {
                bail!("state_store requires an explicit key_file");
            }
            let mut store = SopsFileStore::new(item.store, item.key_file);
            if let Some(path) = &config_path {
                store = store.with_key_resolver(key_resolver(path.clone(), KeyRole::StateStore));
            }
            store
                .recipients()
                .await
                .context("initialize state_store before starting the daemon")?;
            // A credential decryptable by exactly one configured identity can be
            // registered without manual owner bookkeeping. Run discovery before
            // taking the exclusive state lock so SOPS never runs under daemon.lock.
            let mut candidates: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
            for (name, runtime) in &identities {
                // Shared-store records are never inferred from decryptability.
                if runtime.shared_mode {
                    continue;
                }
                for meta in runtime.local_list().await? {
                    candidates.entry(meta.id).or_default().push(name.clone());
                }
            }
            let sops_coordination =
                SopsCoordinationStore::new(config.daemon_id.clone(), store.clone());
            sops_coordination
                .update_if_changed(&mut |state| {
                    let mut changed = state.revision == 0;
                    for (id, owner) in &config.owners {
                        if !state.authorization.entries.contains_key(id)
                            && !backend_owner_skips.contains(id)
                        {
                            state.authorization.register(*id, owner)?;
                            changed = true;
                        }
                    }
                    for (id, names) in &candidates {
                        if names.len() == 1
                            && !state.authorization.entries.contains_key(id)
                            && !state.incoming_blocks(*id)
                        {
                            state.authorization.register(*id, &names[0])?;
                            changed = true;
                        }
                    }
                    Ok(changed)
                })
                .await?;
            let encrypt_store = store.clone();
            let decrypt_store = store.clone();
            let codec = StateCodec {
                encrypt: Arc::new(move |plaintext| {
                    encrypt_store
                        .encrypt_state_bytes_sync("approval-state.json", plaintext)
                        .map_err(std::io::Error::other)
                }),
                decrypt: Arc::new(move |ciphertext| {
                    decrypt_store
                        .decrypt_state_bytes_sync(ciphertext)
                        .map_err(std::io::Error::other)
                }),
            };
            let approval_dir = store.root().to_path_buf();
            let approval_store = Arc::new(FileApprovalStateStore::new(
                approval_dir.clone(),
                Some(codec),
            ));
            let gate = ApprovalGate::with_shared_state(
                approval_timeout_seconds,
                approval_helper,
                approval_dir,
                approval_store,
            );
            (Some(store), Arc::new(sops_coordination), gate)
        } else {
            let coordination = Arc::new(InMemoryCoordinationStore::new(config.daemon_id.clone()));
            if !config.owners.is_empty() {
                coordination
                    .update_if_changed(&mut |state| {
                        let mut changed = false;
                        for (id, owner) in &config.owners {
                            if !state.authorization.entries.contains_key(id)
                                && !backend_owner_skips.contains(id)
                            {
                                state.authorization.register(*id, owner)?;
                                changed = true;
                            }
                        }
                        Ok(changed)
                    })
                    .await?;
            }
            (
                None,
                coordination,
                ApprovalGate::new(approval_timeout_seconds, approval_helper),
            )
        };
        Ok(Self {
            daemon_id: config.daemon_id,
            identities,
            coordination,
            state_store,
            active_operations: OperationSupervisor::default(),
            diagnostics: StdMutex::new(None),
            approval,
        })
    }
    pub(crate) fn has_durable_state(&self) -> bool {
        self.state_store.is_some()
    }
    pub(crate) fn state_store_root(&self) -> Option<&Path> {
        self.state_store.as_ref().map(SopsFileStore::root)
    }
    pub(crate) fn default_audit_log_path(&self) -> Option<PathBuf> {
        self.state_store_root().map(|root| root.join("audit.log"))
    }
    pub(crate) async fn transfer_lock(&self, ticket: Uuid) -> Result<ExclusiveLockGuard> {
        let root = self
            .state_store_root()
            .context("agent management requires a configured durable state_store")?;
        let transfers_dir = root.join("transfers");
        tokio::fs::create_dir_all(&transfers_dir).await?;
        StateLock::new(transfers_dir.join(format!("{ticket}.lock")))
            .lock_exclusive()
            .await
    }
    pub(crate) fn set_diagnostics(&self, diagnostics: Arc<DiagnosticLog>) {
        if let Ok(mut current) = self.diagnostics.lock() {
            *current = Some(diagnostics);
        }
        if let Some(diagnostics) = self.diagnostic_log() {
            self.approval.set_diagnostic_sink(Arc::new(move |message| {
                diagnostics.record("WARN", message);
            }));
        }
    }
    fn diagnostic_log(&self) -> Option<Arc<DiagnosticLog>> {
        self.diagnostics.lock().ok()?.clone()
    }
    pub(super) async fn require_approval(
        &self,
        deadline: tokio::time::Instant,
        principal: &str,
        record: &crate::model::CredentialRecord,
        operation: ApprovalOp,
        target: &str,
        epoch: u64,
    ) -> Result<Option<ApprovalTicket>> {
        if record.approval.is_none() {
            return Ok(None);
        }
        let result = self
            .approval
            .require_until(
                deadline,
                principal,
                record.id,
                &record.name,
                record.approval.as_ref(),
                operation,
                target,
                epoch,
            )
            .await;
        let outcome = match &result {
            Ok(Some(_)) => "allow",
            Ok(None) => return Ok(None),
            Err(error) => error.outcome(),
        };
        self.record_approval_audit(principal, record.id, operation, outcome);
        result.map_err(anyhow::Error::new)
    }

    fn record_approval_audit(
        &self,
        principal: &str,
        credential_id: Uuid,
        operation: ApprovalOp,
        outcome: &str,
    ) {
        let message = format!(
            "approval principal={principal} credential_id={credential_id} operation={} outcome={outcome}",
            operation.as_str(),
        );
        if let Some(diagnostics) = self.diagnostic_log() {
            diagnostics.record("AUDIT", &message);
        } else {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            eprintln!(
                "timestamp={}.{:03} level=AUDIT {message}",
                now.as_secs(),
                now.subsec_millis(),
            );
        }
    }

    pub(super) fn record_grant_release_audit(
        &self,
        principal: &str,
        credential_id: Uuid,
        grant_id: Uuid,
    ) {
        let message = format!(
            "grant_release operation=grant_release principal={principal} credential_id={credential_id} grant_id={grant_id}"
        );
        if let Some(diagnostics) = self.diagnostic_log() {
            diagnostics.record("AUDIT", &message);
        } else {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            eprintln!(
                "timestamp={}.{:03} level=AUDIT {message}",
                now.as_secs(),
                now.subsec_millis(),
            );
        }
    }

    /// One audit line per transfer step. Names and identities only, never values.
    pub(super) fn record_transfer_audit(
        &self,
        principal: &str,
        credential_id: Uuid,
        operation: &str,
        target: &str,
    ) {
        let message = format!(
            "{operation} operation={operation} principal={principal} credential_id={credential_id} target={target}"
        );
        if let Some(diagnostics) = self.diagnostic_log() {
            diagnostics.record("AUDIT", &message);
        } else {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            eprintln!(
                "timestamp={}.{:03} level=AUDIT {message}",
                now.as_secs(),
                now.subsec_millis(),
            );
        }
    }

    pub(super) fn record_credential_deleted_audit(
        &self,
        principal: &str,
        credential_id: Uuid,
        name: &str,
    ) {
        let safe_name = serde_json::to_string(name).unwrap_or_else(|_| "\"<invalid>\"".into());
        let message = format!(
            "credential_deleted credential_id={credential_id} name={safe_name} principal={principal}"
        );
        if let Some(diagnostics) = self.diagnostic_log() {
            diagnostics.record("AUDIT", &message);
        } else {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            eprintln!(
                "timestamp={}.{:03} level=AUDIT {message}",
                now.as_secs(),
                now.subsec_millis(),
            );
        }
    }

    pub(crate) async fn run_agent_operation(
        self: Arc<Self>,
        identity: String,
        method: String,
        params: Value,
    ) -> Result<Value> {
        let supervisor = self.active_operations.clone();
        let operation = match method.as_str() {
            "list_credentials"
            | "describe_credential"
            | "http_request"
            | "write_credential_file"
            | "run_with_credentials"
            | "save_credential"
            | "update_credential_metadata"
            | "credential_delete"
            | "grant_create"
            | "grant_revoke"
            | "grant_release"
            | "transfer_start"
            | "transfer_resume"
            | "transfer_cancel"
            | "credential_status"
            | "list_identities" => method.as_str(),
            _ => "unknown",
        }
        .to_owned();
        let state = self.clone();
        let result = supervisor
            .run(async move { state.perform(&identity, &method, params).await })
            .await;
        if result.is_err()
            && let Some(diagnostics) = self.diagnostic_log()
        {
            diagnostics.record("ERROR", &format!("agent operation {operation} failed"));
        }
        result
    }
    async fn run_cli_operation(self: Arc<Self>, identity: String, params: Value) -> Result<Value> {
        let supervisor = self.active_operations.clone();
        supervisor
            .run(async move { self.expand_for_cli(&identity, params).await })
            .await
    }
    pub(crate) async fn shutdown_operations(&self) {
        let interrupted = self
            .active_operations
            .shutdown(Duration::from_secs(30))
            .await;
        if interrupted != 0 {
            let message = format!(
                "stopped {interrupted} unfinished operations after shutdown grace; inspect durable transfer status after restart"
            );
            if let Some(diagnostics) = self.diagnostic_log() {
                diagnostics.record("WARN", &message);
            } else {
                eprintln!("credinject {message}");
            }
        }
    }
    /// Plaintext only to the local one-shot CLI (`credinject expand`), never
    /// through Agent RPC or public MCP.
    async fn expand_for_cli(&self, identity: &str, params: Value) -> Result<Value> {
        let id = Uuid::parse_str(
            params
                .get("credential_id")
                .and_then(Value::as_str)
                .context("resolve requires credential_id")?,
        )
        .context("invalid credential UUID")?;
        let names: Vec<String> = serde_json::from_value(
            params
                .get("fields")
                .cloned()
                .context("resolve requires fields")?,
        )
        .context("fields must be a string array")?;
        if names.is_empty()
            || names.len() > 8
            || names.iter().any(|name| name.is_empty() || name.len() > 128)
        {
            bail!("requests must name 1..8 valid fields");
        }
        self.register_discovered(Some(id)).await?;
        let runtime = self.identities.get(identity).context("unknown identity")?;
        // Backend items are authorized by the identity's backend, not by state.
        let backend_item = self.is_backend_item(runtime, id).await?;
        let (mut record, mut epoch, observed_revision) = {
            let state = self.coordination.load().await?;
            if !backend_item
                && self.has_durable_state()
                && state.authorization.owner(id) != Some(identity)
            {
                bail!("credential is not owned by the selected identity");
            }
            if !backend_item && !state.owner_can_use(identity, id, unix_seconds()) {
                if let Some(message) =
                    operations::owner_unavailable_message(&state, identity, id, unix_seconds())
                {
                    bail!("{message}");
                }
                bail!("credential unavailable during loan or transfer");
            }
            let epoch = state
                .authorization
                .entries
                .get(&id)
                .map(|entry| entry.epoch)
                .unwrap_or(0);
            let observed_revision = state.revision;
            drop(state);
            let record = runtime
                .resolve(id)
                .await
                .context("credential unavailable")?;
            (record, epoch, observed_revision)
        };
        if record.approval.is_none() {
            let latest_state = self.coordination.load().await?;
            if latest_state.revision != observed_revision {
                if !backend_item
                    && self.has_durable_state()
                    && latest_state.authorization.owner(id) != Some(identity)
                {
                    bail!("credential is not owned by the selected identity");
                }
                if !backend_item && !latest_state.owner_can_use(identity, id, unix_seconds()) {
                    if let Some(message) = operations::owner_unavailable_message(
                        &latest_state,
                        identity,
                        id,
                        unix_seconds(),
                    ) {
                        bail!("{message}");
                    }
                    bail!("credential unavailable during loan or transfer");
                }
            }
        } else {
            let deadline = self.approval.new_deadline();
            loop {
                let operation = ApprovalOp::CliExpand;
                let target = format!("resolve fields: {}", names.join(", "));
                let approval = self
                    .require_approval(deadline, identity, &record, operation, &target, epoch)
                    .await?;
                let state = self.coordination.load().await?;
                if !backend_item
                    && self.has_durable_state()
                    && state.authorization.owner(id) != Some(identity)
                {
                    bail!("credential is not owned by the selected identity");
                }
                if !backend_item && !state.owner_can_use(identity, id, unix_seconds()) {
                    if let Some(message) =
                        operations::owner_unavailable_message(&state, identity, id, unix_seconds())
                    {
                        bail!("{message}");
                    }
                    bail!("credential unavailable during loan or transfer");
                }
                let current_epoch = state
                    .authorization
                    .entries
                    .get(&id)
                    .map(|entry| entry.epoch)
                    .unwrap_or(0);
                drop(state);
                let current = runtime
                    .resolve(id)
                    .await
                    .context("credential unavailable")?;
                if let Some(ticket) = approval {
                    if !self.approval.consume(
                        ticket,
                        identity,
                        id,
                        current.approval.as_ref(),
                        operation,
                        current_epoch,
                    ) {
                        record = current;
                        epoch = current_epoch;
                        continue;
                    }
                } else if current.approval.is_some() {
                    record = current;
                    epoch = current_epoch;
                    continue;
                }
                record = current;
                break;
            }
        }
        let mut fields = BTreeMap::new();
        for name in names {
            let value = if name == "secret" {
                &record.secret
            } else {
                record
                    .fields
                    .get(&name)
                    .context("credential field not found")?
            };
            if value.is_empty() {
                bail!("requested credential field is empty");
            }
            fields.insert(name, value.clone());
        }
        Ok(json!({"fields":fields}))
    }

    /// Identity check shared by the one-shot helpers. Denials are audited.
    fn cli_runtime(&self, identity: &str) -> Result<&IdentityRuntime> {
        let Some(runtime) = self.identities.get(identity) else {
            self.record_cli_audit(identity, None, "denied");
            bail!("unknown identity");
        };
        Ok(runtime)
    }

    /// Maps a Credential UUID, or an exact unique name visible to the identity, to its ID.
    async fn cli_credential_id(
        &self,
        identity: &str,
        runtime: &IdentityRuntime,
        credential: &str,
    ) -> Result<Uuid> {
        if let Ok(id) = Uuid::parse_str(credential) {
            return Ok(id);
        }
        let listed = runtime.list().await.context("credential unavailable");
        let matches: Vec<Uuid> = match listed {
            Ok(merged) => merged
                .items
                .into_iter()
                .filter(|item| item.name == credential)
                .map(|item| item.id)
                .collect(),
            Err(error) => {
                self.record_cli_audit(identity, None, "error");
                return Err(error);
            }
        };
        match matches.as_slice() {
            [id] => Ok(*id),
            [] => {
                self.record_cli_audit(identity, None, "error");
                bail!("credential not found");
            }
            _ => {
                self.record_cli_audit(identity, None, "error");
                bail!("credential name is ambiguous; use the credential UUID");
            }
        }
    }

    /// Resolves the credential references of `credinject expand`. Each `(credential,
    /// fields)` request is looked up by UUID or exact name; requests naming the same Credential
    /// are merged so each distinct Credential is resolved once (one audit line).
    /// Returns the selected field values per requested credential reference. Any
    /// failure fails the whole batch, so no partial result is returned.
    pub(crate) async fn expand_batch(
        self: Arc<Self>,
        identity: &str,
        requests: &BTreeMap<String, BTreeSet<String>>,
    ) -> Result<BTreeMap<String, BTreeMap<String, String>>> {
        let runtime = self.cli_runtime(identity)?;
        let mut ids: BTreeMap<String, Uuid> = BTreeMap::new();
        let mut merged: BTreeMap<Uuid, BTreeSet<String>> = BTreeMap::new();
        for (credential, fields) in requests {
            let id = self
                .cli_credential_id(identity, runtime, credential)
                .await?;
            ids.insert(credential.clone(), id);
            merged.entry(id).or_default().extend(fields.iter().cloned());
        }
        let mut resolved: BTreeMap<Uuid, BTreeMap<String, String>> = BTreeMap::new();
        for (id, fields) in merged {
            let names: Vec<String> = fields.into_iter().collect();
            let result = self
                .clone()
                .run_cli_operation(
                    identity.to_owned(),
                    json!({"credential_id": id.to_string(), "fields": names}),
                )
                .await;
            self.record_cli_audit(
                identity,
                Some(id),
                if result.is_ok() { "allow" } else { "error" },
            );
            let value = result?;
            resolved.insert(id, serde_json::from_value(value["fields"].clone())?);
        }
        let mut output = BTreeMap::new();
        for (credential, id) in ids {
            let fields = resolved.get(&id).context("credential not resolved")?;
            output.insert(credential, fields.clone());
        }
        Ok(output)
    }

    /// One audit line per one-shot resolve; carries no field names or values.
    fn record_cli_audit(&self, principal: &str, credential_id: Option<Uuid>, outcome: &str) {
        let principal = serde_json::to_string(principal).unwrap_or_else(|_| "\"<invalid>\"".into());
        let credential = credential_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| "unresolved".into());
        let message = format!(
            "operation=cli_expand principal={principal} credential_id={credential} outcome={outcome}"
        );
        if let Some(diagnostics) = self.diagnostic_log() {
            diagnostics.record("AUDIT", &message);
        } else {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            eprintln!(
                "timestamp={}.{:03} level=AUDIT {message}",
                now.as_secs(),
                now.subsec_millis(),
            );
        }
    }
}
pub(crate) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub(crate) fn valid_identity(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
    {
        bail!("identity must contain 1..64 ASCII letters, digits, underscores, dashes or dots");
    }
    Ok(())
}

pub(crate) async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {result=tokio::signal::ctrl_c()=>{result?;},_=terminate.recv()=>{}}
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}
