//! Encrypted backend adapter for trusted Owner/Grant coordination.
//!
//! Single-writer only: the trusted Owner service must serialize all
//! grant mutations. Do not point independent Agent MCP instances directly at
//! this state file and treat filesystem visibility as authorization.
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use crate::{
    authorization::AuthorizationState,
    coordination::CoordinationState,
    store::{SopsFileStore, StateLock},
};

pub const DEFAULT_COORDINATION_STATE_FILE: &str = "daemon-state.json";

/// Transactional persistence interface for [`CoordinationState`].
///
/// SOPS stores use [`StateLock`] (`daemon.lock`) and ciphertext-byte read caching;
/// an OpenBao implementation can implement `update_if_changed` using KV v2 CAS
/// retries without local file locks.
#[async_trait]
pub trait CoordinationStore: Send + Sync {
    async fn load(&self) -> Result<CoordinationState>;

    /// Reloads the latest state under exclusive serialization (or CAS),
    /// invokes `mutate`, and when `mutate` returns `Ok(true)`, increments
    /// `revision` by `1`, validates, persists, and refreshes any read cache.
    async fn update_if_changed(
        &self,
        mutate: &mut (dyn for<'a> FnMut(&'a mut CoordinationState) -> Result<bool> + Send),
    ) -> Result<CoordinationState>;
}

/// Typed closure ergonomics over any [`CoordinationStore`] (including `dyn CoordinationStore`).
#[async_trait]
pub trait CoordinationStoreExt: CoordinationStore {
    /// Runs a transactional read-modify-write cycle that persists on `Ok(output)`.
    async fn update<F, T>(&self, mut mutate: F) -> Result<(CoordinationState, T)>
    where
        F: FnMut(&mut CoordinationState) -> Result<T> + Send,
        T: Send,
    {
        let mut output: Option<T> = None;
        let state = self
            .update_if_changed(&mut |state| {
                let result = mutate(state)?;
                output = Some(result);
                Ok(true)
            })
            .await?;
        Ok((state, output.expect("mutate succeeded before commit")))
    }
}

impl<S: CoordinationStore + ?Sized> CoordinationStoreExt for S {}

#[derive(Clone)]
struct CachedCoordinationState {
    ciphertext: Vec<u8>,
    state: CoordinationState,
}

#[derive(Clone)]
pub struct SopsCoordinationStore {
    daemon_id: String,
    credential_store: SopsFileStore,
    state_filename: String,
    lock: StateLock,
    cache: Arc<StdMutex<Option<CachedCoordinationState>>>,
}

impl SopsCoordinationStore {
    pub fn new(daemon_id: impl Into<String>, credential_store: SopsFileStore) -> Self {
        let lock = StateLock::for_state_store(credential_store.root());
        Self {
            daemon_id: daemon_id.into(),
            credential_store,
            state_filename: DEFAULT_COORDINATION_STATE_FILE.to_owned(),
            lock,
            cache: Arc::new(StdMutex::new(None)),
        }
    }

    pub fn with_state_filename(mut self, filename: impl Into<String>) -> Self {
        self.state_filename = filename.into();
        self
    }

    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock = StateLock::with_timeout(self.lock.path(), timeout);
        self
    }

    pub fn lock(&self) -> &StateLock {
        &self.lock
    }

    pub fn state_path(&self) -> PathBuf {
        self.credential_store.root().join(&self.state_filename)
    }

    pub async fn update<F, T>(&self, mutate: F) -> Result<(CoordinationState, T)>
    where
        F: FnMut(&mut CoordinationState) -> Result<T> + Send,
        T: Send,
    {
        CoordinationStoreExt::update(self, mutate).await
    }


    fn cached_if_unchanged(&self, ciphertext: &[u8]) -> Option<CoordinationState> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .as_ref()
            .filter(|cached| cached.ciphertext == ciphertext)
            .map(|cached| cached.state.clone())
    }

    fn set_cache(&self, ciphertext: Vec<u8>, state: CoordinationState) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        *cache = Some(CachedCoordinationState { ciphertext, state });
    }

    fn clear_cache(&self) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        *cache = None;
    }

    async fn load_or_cache_hit(&self, encrypted: Vec<u8>) -> Result<CoordinationState> {
        if let Some(cached) = self.cached_if_unchanged(&encrypted) {
            return Ok(cached);
        }
        let state: CoordinationState = self.credential_store.decrypt_state_json(&encrypted).await?;
        state.check(&self.daemon_id)?;
        self.set_cache(encrypted, state.clone());
        Ok(state)
    }
}

#[async_trait]
impl CoordinationStore for SopsCoordinationStore {
    async fn load(&self) -> Result<CoordinationState> {
        let guard = self.lock.lock_shared().await?;
        let Some(encrypted) = self
            .credential_store
            .read_state_ciphertext(&self.state_filename)
            .await?
        else {
            self.clear_cache();
            if !guard.is_empty()? {
                bail!(
                    "initialized daemon state is missing; restore it instead of resetting ownership"
                );
            }
            bail!("daemon state is missing; initialize it before loading");
        };
        self.load_or_cache_hit(encrypted).await
    }

    async fn update_if_changed(
        &self,
        mutate: &mut (dyn for<'a> FnMut(&'a mut CoordinationState) -> Result<bool> + Send),
    ) -> Result<CoordinationState> {
        let mut guard = self.lock.lock_exclusive().await?;
        let current = match self
            .credential_store
            .read_state_ciphertext(&self.state_filename)
            .await?
        {
            Some(encrypted) => self.load_or_cache_hit(encrypted).await?,
            None => {
                self.clear_cache();
                if !guard.is_empty()? {
                    bail!(
                        "initialized daemon state is missing; restore it instead of resetting ownership"
                    );
                }
                CoordinationState::new(self.daemon_id.clone())
            }
        };
        let mut next = current.clone();
        if !mutate(&mut next)? {
            return Ok(current);
        }
        next.revision = next
            .revision
            .checked_add(1)
            .context("coordination state revision overflow")?;
        next.check(&self.daemon_id)?;
        let encrypted = self
            .credential_store
            .encrypt_and_publish_state_json(&self.state_filename, &next)
            .await?;
        guard.mark_initialized()?;
        self.set_cache(encrypted, next.clone());
        Ok(next)
    }
}

#[async_trait]
pub trait AuthorizationStateStore: Send + Sync {
    async fn load(&self) -> Result<AuthorizationState>;
    async fn save(&self, policy: &AuthorizationState) -> Result<()>;
}

#[derive(Clone)]
pub struct SopsAuthorizationStore {
    pub credential_store: SopsFileStore,
}

impl SopsAuthorizationStore {
    pub fn new(credential_store: SopsFileStore) -> Self {
        Self { credential_store }
    }
}

#[async_trait]
impl AuthorizationStateStore for SopsAuthorizationStore {
    async fn load(&self) -> Result<AuthorizationState> {
        let policy: AuthorizationState = self
            .credential_store
            .load_encrypted_json("authorization.json")
            .await?
            .unwrap_or_default();
        policy.check()?;
        Ok(policy)
    }

    async fn save(&self, policy: &AuthorizationState) -> Result<()> {
        policy.check()?;
        self.credential_store
            .save_encrypted_json("authorization.json", policy)
            .await
    }
}

