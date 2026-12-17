//! Trusted authorization state machine. No public MCP tools or networking are
//! registered here. Callers must authenticate the principal before invoking it.
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Sentinel error text: the caller replaces it with the generic unavailable hint.
pub const RELEASE_UNAVAILABLE: &str = "release target unavailable";
pub const RELEASE_OWNER_USES_REVOKE: &str =
    "only the borrower can release a loan; the owner uses revoke";
pub const RELEASE_NOT_ACTIVE: &str = "grant is no longer active";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantScope {
    pub operations: BTreeSet<String>,
    #[serde(default)]
    pub origins: BTreeSet<String>,
}
impl GrantScope {
    /// Borrow rights are scoped to a credential, operation, borrower, and
    /// expiration. Origin matching is intentionally not part of this release.
    /// Keep legacy 'origins' in persisted SOPS state for compatibility only.
    pub fn http_unrestricted() -> Self {
        Self {
            operations: ["http_request".to_owned()].into(),
            origins: BTreeSet::new(),
        }
    }

    fn validate(&self) -> Result<()> {
        if self.operations.is_empty() {
            bail!("grant must authorize an operation");
        }
        if !self
            .operations
            .iter()
            .all(|op| matches!(op.as_str(), "http_request" | "native_login"))
        {
            bail!("unsupported grant operation");
        }
        Ok(())
    }

    fn allows(&self, operation: &str, _origin: &str) -> bool {
        self.operations.contains(operation)
    }
}
/// Loan concurrency mode. `exclusive` (the default, and the only mode in
/// persisted state written before this field existed) suspends owner use and
/// allows one active borrower. `shared` keeps the owner usable and allows
/// several concurrent borrowers, but never mixes with an active exclusive
/// loan on the same credential.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantMode {
    #[default]
    Exclusive,
    Shared,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BorrowGrant {
    pub id: Uuid,
    pub credential_id: Uuid,
    pub borrower: String,
    pub scope: GrantScope,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revoked: bool,
    pub epoch: u64,
    /// Missing in state persisted before shared loans existed; reads as
    /// exclusive so old records keep their suspension behavior.
    #[serde(default)]
    pub mode: GrantMode,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingTransfer {
    pub id: Uuid,
    pub to: String,
    pub initiated: u64,
    pub expires_at: u64,
    pub epoch: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnedEntry {
    pub owner: String,
    pub epoch: u64,
    pub grants: BTreeMap<Uuid, BorrowGrant>,
    pub pending: Option<PendingTransfer>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorizationState {
    pub version: u32,
    pub entries: BTreeMap<Uuid, OwnedEntry>,
}
impl Default for AuthorizationState {
    fn default() -> Self {
        Self {
            version: 1,
            entries: BTreeMap::new(),
        }
    }
}
impl AuthorizationState {
    pub fn check(&self) -> Result<()> {
        if self.version != 1 {
            bail!("unsupported authorization state version");
        }
        for (id, entry) in &self.entries {
            principal(&entry.owner)?;
            if let Some(transfer) = &entry.pending {
                principal(&transfer.to)?;
                if transfer.epoch != entry.epoch || transfer.expires_at <= transfer.initiated {
                    bail!("invalid pending ownership transfer");
                }
            }
            for (grant_id, grant) in &entry.grants {
                principal(&grant.borrower)?;
                grant.scope.validate()?;
                if grant.id != *grant_id
                    || grant.credential_id != *id
                    || grant.epoch != entry.epoch
                    || grant.issued_at >= grant.expires_at
                {
                    bail!("invalid stored borrow grant");
                }
            }
        }
        Ok(())
    }
    fn owned(&mut self, principal: &str, id: Uuid) -> Result<&mut OwnedEntry> {
        let Some(entry) = self.entries.get_mut(&id) else {
            bail!("not authorized as owner")
        };
        if entry.owner != principal {
            bail!("not authorized as owner");
        }
        Ok(entry)
    }
    pub fn register(&mut self, id: Uuid, authenticated_owner: &str) -> Result<()> {
        self.check()?;
        principal(authenticated_owner)?;
        if self.entries.contains_key(&id) {
            bail!("already registered");
        }
        self.entries.insert(
            id,
            OwnedEntry {
                owner: authenticated_owner.to_owned(),
                epoch: 0,
                grants: BTreeMap::new(),
                pending: None,
            },
        );
        Ok(())
    }
    // Keep the authenticated owner, credential, borrower, scope, mode, and
    // time bounds explicit at this authorization boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn borrow(
        &mut self,
        authenticated_owner: &str,
        id: Uuid,
        borrower: &str,
        scope: GrantScope,
        mode: GrantMode,
        now: u64,
        expires: u64,
    ) -> Result<Uuid> {
        self.check()?;
        principal(borrower)?;
        scope.validate()?;
        if expires <= now || expires - now > 86400 {
            bail!("grant lifetime must be at most 24h");
        }
        let entry = self.owned(authenticated_owner, id)?;
        if entry.pending.is_some() {
            bail!("transfer pending");
        }
        if entry.owner == borrower {
            bail!("owner cannot borrow from self");
        }
        entry
            .grants
            .retain(|_, grant| !grant.revoked && grant.expires_at > now);
        let active: Vec<&BorrowGrant> = entry
            .grants
            .values()
            .filter(|g| {
                !g.revoked && g.epoch == entry.epoch && now >= g.issued_at && now < g.expires_at
            })
            .collect();
        // One mode per credential at a time: mixing an exclusive and a shared
        // loan would make owner-suspension depend on which grant is active,
        // so a new grant is rejected while any active grant has a different
        // mode. Revoke the existing loan first.
        if active.iter().any(|g| g.mode != mode) {
            bail!(
                "credential already has an active loan with a different mode; revoke the loan first"
            );
        }
        if matches!(mode, GrantMode::Exclusive) && !active.is_empty() {
            bail!("credential already has an active borrower; revoke the loan first");
        }
        if matches!(mode, GrantMode::Shared) && active.iter().any(|g| g.borrower == borrower) {
            bail!("borrower already has an active loan on this credential");
        }
        let grant_id = Uuid::new_v4();
        entry.grants.insert(
            grant_id,
            BorrowGrant {
                id: grant_id,
                credential_id: id,
                borrower: borrower.to_owned(),
                scope,
                issued_at: now,
                expires_at: expires,
                revoked: false,
                epoch: entry.epoch,
                mode,
            },
        );
        Ok(grant_id)
    }
    /// Grant UUID is only a reference; caller identity MUST be verified by
    /// the trusted Owner service. No material is returned from this method.
    pub fn authorize(
        &self,
        authenticated_borrower: &str,
        grant_id: Uuid,
        operation: &str,
        origin: &str,
        now: u64,
    ) -> Result<Uuid> {
        self.check()?;
        for (id, entry) in &self.entries {
            if let Some(grant) = entry.grants.get(&grant_id) {
                if entry.pending.is_some()
                    || grant.borrower != authenticated_borrower
                    || grant.revoked
                    || grant.epoch != entry.epoch
                    || now < grant.issued_at
                    || now >= grant.expires_at
                    || !grant.scope.allows(operation, origin)
                {
                    bail!("borrow not authorized");
                }
                return Ok(*id);
            }
        }
        bail!("borrow not authorized")
    }
    pub fn revoke(&mut self, authenticated_owner: &str, id: Uuid, grant_id: Uuid) -> Result<()> {
        self.check()?;
        let entry = self.owned(authenticated_owner, id)?;
        let Some(grant) = entry.grants.get_mut(&grant_id) else {
            bail!("grant not found");
        };
        grant.revoked = true;
        Ok(())
    }
    /// The borrower named in a grant ends its own loan early. Same state
    /// transition as an owner revoke. A third identity gets `RELEASE_UNAVAILABLE`
    /// (the caller maps it to the generic hint so the grant is not revealed).
    pub fn release(
        &mut self,
        authenticated_borrower: &str,
        id: Uuid,
        grant_id: Uuid,
        now: u64,
    ) -> Result<()> {
        self.check()?;
        let Some(entry) = self.entries.get_mut(&id) else {
            bail!(RELEASE_UNAVAILABLE);
        };
        let epoch = entry.epoch;
        let owner_is_caller = entry.owner == authenticated_borrower;
        let Some(grant) = entry.grants.get_mut(&grant_id) else {
            bail!(RELEASE_UNAVAILABLE);
        };
        if grant.borrower != authenticated_borrower {
            if owner_is_caller {
                bail!(RELEASE_OWNER_USES_REVOKE);
            }
            bail!(RELEASE_UNAVAILABLE);
        }
        if grant.revoked || grant.epoch != epoch || now < grant.issued_at || now >= grant.expires_at
        {
            bail!(RELEASE_NOT_ACTIVE);
        }
        grant.revoked = true;
        Ok(())
    }
    pub fn begin_transfer(
        &mut self,
        authenticated_owner: &str,
        id: Uuid,
        to: &str,
        now: u64,
        expires: u64,
    ) -> Result<Uuid> {
        self.check()?;
        principal(to)?;
        if expires <= now || expires - now > 3600 {
            bail!("transfer must expire within 1h");
        }
        let entry = self.owned(authenticated_owner, id)?;
        if entry.pending.is_some() || entry.owner == to {
            bail!("invalid transfer");
        }
        let ticket = Uuid::new_v4();
        entry.pending = Some(PendingTransfer {
            id: ticket,
            to: to.to_owned(),
            initiated: now,
            expires_at: expires,
            epoch: entry.epoch,
        });
        Ok(ticket)
    }
    pub fn cancel_transfer(&mut self, authenticated_owner: &str, id: Uuid) -> Result<()> {
        self.check()?;
        self.owned(authenticated_owner, id)?.pending = None;
        Ok(())
    }
    /// Trusted coordinator ONLY: call after destination has authenticated,
    /// imported and verified material. This does not perform migration or
    /// revoke previously copied plaintext.
    pub fn commit_verified_transfer(
        &mut self,
        authenticated_owner: &str,
        id: Uuid,
        ticket: Uuid,
        verified_recipient: &str,
        now: u64,
    ) -> Result<()> {
        self.check()?;
        let entry = self.owned(authenticated_owner, id)?;
        let Some(p) = entry.pending.as_ref() else {
            bail!("no pending transfer");
        };
        if p.id != ticket
            || p.to != verified_recipient
            || p.epoch != entry.epoch
            || now < p.initiated
            || now >= p.expires_at
        {
            bail!("transfer not authorized");
        }
        let next_owner = p.to.clone();
        let epoch = entry
            .epoch
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("epoch overflow"))?;
        entry.owner = next_owner;
        entry.epoch = epoch;
        entry.pending = None;
        entry.grants.clear();
        Ok(())
    }
    /// Resolve an active owner-side Borrow Grant for one use. Caller identity
    /// is obtained from the daemon connection, not an MCP argument.
    pub fn authorized_borrow_owner(
        &self,
        authenticated_borrower: &str,
        credential_id: Uuid,
        operation: &str,
        origin: &str,
        now: u64,
    ) -> Option<&str> {
        self.check().ok()?;
        let entry = self.entries.get(&credential_id)?;
        if entry.pending.is_some() {
            return None;
        }
        for grant in entry.grants.values() {
            if grant.borrower == authenticated_borrower
                && self
                    .authorize(authenticated_borrower, grant.id, operation, origin, now)
                    .is_ok()
            {
                return Some(entry.owner.as_str());
            }
        }
        None
    }

    /// For non-secret discovery in an authenticated Borrower connection.
    /// Grant possession by itself is not sufficient: identity and validity
    /// must match, and actual operations check scope again at execution.
    pub fn borrowed_credentials(&self, borrower: &str, now: u64) -> Vec<(Uuid, String)> {
        if self.check().is_err() {
            return Vec::new();
        }
        self.entries
            .iter()
            .filter_map(|(id, entry)| {
                if entry.pending.is_some() {
                    return None;
                }
                entry
                    .grants
                    .values()
                    .any(|grant| {
                        grant.borrower == borrower
                            && !grant.revoked
                            && grant.epoch == entry.epoch
                            && now >= grant.issued_at
                            && now < grant.expires_at
                            && grant.scope.operations.contains("http_request")
                    })
                    .then(|| (*id, entry.owner.clone()))
            })
            .collect()
    }

    pub fn owner(&self, id: Uuid) -> Option<&str> {
        self.entries.get(&id).map(|e| e.owner.as_str())
    }
}
fn principal(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 129
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':' | b'/'))
    {
        bail!("invalid authenticated principal");
    }
    Ok(())
}

