use super::*;
use crate::{
    approval::{ApprovalError, ApprovalOp},
    authorization::{BorrowGrant, GrantMode, GrantScope, OwnedEntry},
    coordination::{CoordinationState, IncomingTransfer, OutgoingTransfer, TransferPhase},
    http::HttpRequest,
    model::{
        ApprovalPolicy, ApprovalPromptLevel, BorrowedGrant, CredentialRecord, CredentialSummary,
        LentGrant, PendingTransferInfo,
    },
};
use base64::Engine;
const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

struct CredentialRemovalSnapshot {
    record: CredentialRecord,
    revision: Option<String>,
    encrypted: Option<Vec<u8>>,
}

const DELETE_NOT_AUTHORIZED: &str = UNAVAILABLE_GENERIC;
const BACKEND_GRANT_REFUSED: &str =
    "access to backend items is controlled by the backend's policy; backend items cannot be lent";
const BACKEND_TRANSFER_REFUSED: &str = "access to backend items is controlled by the backend's policy; backend items cannot be transferred";
const DELETE_PENDING_TRANSFER: &str =
    "credential has a pending ownership transfer; complete or cancel it before deletion";
const DELETE_ACTIVE_LOAN: &str =
    "credential is currently lent; end or revoke the loan before deletion";

/// Fixed agent-visible text when durable credential state cannot be used.
pub(super) const STATE_UNAVAILABLE: &str =
    "credential state is temporarily unavailable; retry later";

fn unavailable_hint(identity: &str) -> String {
    format!(
        "credential unavailable or not authorized; if another identity owns it, its owner can grant it to identity '{identity}' with manage_credential grant"
    )
}

const LOCAL_RESOLVE_ATTEMPTS: usize = 3;
const LOCAL_RESOLVE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(25);

/// Bounded retry for a local credential read or SOPS decrypt. A single failure
/// caused by a concurrent writer, a briefly held handle or a slow sops start
/// usually clears on a short second attempt. Returns the last error after
/// `LOCAL_RESOLVE_ATTEMPTS` tries.
async fn resolve_with_retry<T, F, Fut>(mut attempt: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut last = None;
    for index in 0..LOCAL_RESOLVE_ATTEMPTS {
        match attempt().await {
            Ok(value) => return Ok(value),
            Err(error) => last = Some(error),
        }
        if index + 1 < LOCAL_RESOLVE_ATTEMPTS {
            tokio::time::sleep(LOCAL_RESOLVE_RETRY_DELAY).await;
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!(STATE_UNAVAILABLE)))
}

pub(super) fn owner_unavailable_message(
    state: &CoordinationState,
    identity: &str,
    id: Uuid,
    now: u64,
) -> Option<String> {
    let entry = state.authorization.entries.get(&id)?;
    if entry.owner != identity {
        return None;
    }
    if let Some(transfer) = &entry.pending {
        return Some(format!(
            "credential unavailable to its owner: pending transfer to identity '{}' (transfer {}); resolve it with manage_credential action cancel_transfer or resume_transfer",
            transfer.to, transfer.id
        ));
    }
    entry
        .grants
        .values()
        .find(|grant| {
            grant.mode == GrantMode::Exclusive
                && !grant.revoked
                && grant.epoch == entry.epoch
                && now >= grant.issued_at
                && now < grant.expires_at
        })
        .map(|grant| {
            format!(
                "credential unavailable to its owner: loaned to identity '{}' until {} (grant {}); revoke it with manage_credential action revoke",
                grant.borrower, grant.expires_at, grant.id
            )
        })
}

/// The first active loan grant for `borrower` on this credential, using the
/// same validity test as `owner_unavailable_message` (not revoked, current
/// epoch, issued_at <= now < expires_at). `None` when there is no active grant.
fn active_borrow_grant<'a>(
    entry: &'a OwnedEntry,
    borrower: &str,
    now: u64,
) -> Option<&'a BorrowGrant> {
    entry.grants.values().find(|grant| {
        grant.borrower == borrower
            && !grant.revoked
            && grant.epoch == entry.epoch
            && now >= grant.issued_at
            && now < grant.expires_at
    })
}

pub(super) fn save_output_error(error: &anyhow::Error) -> &'static str {
    if let Some(approval) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ApprovalError>())
    {
        return match approval {
            ApprovalError::Denied => "credential requires owner approval; approval was denied",
            ApprovalError::TimedOut => "credential requires owner approval; approval timed out",
            ApprovalError::Unavailable => {
                "credential requires owner approval; no approval prompt is available"
            }
            ApprovalError::QueueFull => {
                "credential requires owner approval; too many approval requests are pending"
            }
            ApprovalError::RecentDeny => {
                "credential requires owner approval; a recent request was denied"
            }
            ApprovalError::PolicyOwnerControlled => {
                "approval policy is owner-controlled and cannot be changed through MCP"
            }
        };
    }
    if error.chain().any(|cause| {
        cause
            .downcast_ref::<crate::store::StateUnavailableError>()
            .is_some()
    }) {
        return STATE_UNAVAILABLE;
    }
    let message = error.to_string();
    if message == STATE_UNAVAILABLE {
        STATE_UNAVAILABLE
    } else if message
        .contains("credential changed while updating; refusing to overwrite a concurrent edit")
    {
        "credential changed while updating; refusing to overwrite a concurrent edit"
    } else if message.contains("credential already exists") {
        "credential already exists"
    } else if message.contains("external Backend is locked") {
        "external Backend is locked"
    } else if message.contains("external Backend request timed out") {
        "external Backend request timed out"
    } else if message.contains("external Backend unavailable") {
        "external Backend unavailable"
    } else if message.contains("Backend does not support requested write operation") {
        "Backend does not support requested write operation"
    } else if message.contains("external Backend rejected invalid credential data") {
        "external Backend rejected invalid credential data"
    } else if message.contains("credential not owned or currently unavailable for updates") {
        "credential not owned or currently unavailable for updates"
    } else {
        UNAVAILABLE_GENERIC
    }
}

fn field<'a>(params: &'a Value, name: &str) -> Result<&'a str> {
    params
        .get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("missing {name}"))
}
fn uuid(params: &Value, name: &str) -> Result<Uuid> {
    Uuid::parse_str(field(params, name)?).with_context(|| format!("invalid {name}"))
}

fn apply_credential_update(
    record: &mut CredentialRecord,
    requested_name: &Option<String>,
    requested_description: &Option<String>,
    requested_secret: &Option<String>,
    requested_fields: &Option<BTreeMap<String, String>>,
) -> Result<()> {
    let approval = record.approval.clone();
    if let Some(name) = requested_name {
        record.name = name.clone();
    }
    if let Some(description) = requested_description {
        record.description = description.clone();
    }
    if let Some(secret) = requested_secret {
        record.secret = secret.clone();
    }
    if let Some(fields) = requested_fields {
        for (name, value) in fields {
            if value.is_empty() {
                record.fields.remove(name);
            } else {
                record.fields.insert(name.clone(), value.clone());
            }
        }
    }
    if record.approval != approval {
        return Err(crate::approval::ApprovalError::PolicyOwnerControlled.into());
    }
    crate::http::validate_credential(record)?;
    Ok(())
}

fn approval_epoch(state: &CoordinationState, id: Uuid) -> u64 {
    state
        .authorization
        .entries
        .get(&id)
        .map(|entry| entry.epoch)
        .unwrap_or(0)
}

pub(super) struct PreapprovedCredentialWrite {
    id: Uuid,
    policy: ApprovalPolicy,
    epoch: u64,
}

fn approval_http_target(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(url) => match (url.scheme(), url.host_str(), url.port_or_known_default()) {
            (scheme, Some(host), Some(port)) => format!("{scheme}://{host}:{port}"),
            (scheme, Some(host), None) => format!("{scheme}://{host}"),
            _ => "invalid request destination".into(),
        },
        Err(_) => "invalid request destination".into(),
    }
}

fn unregistered_discovery_candidates(
    state: &CoordinationState,
    candidates: BTreeMap<Uuid, Vec<String>>,
) -> BTreeMap<Uuid, Vec<String>> {
    candidates
        .into_iter()
        .filter(|(id, owners)| {
            owners.len() == 1
                && !state.authorization.entries.contains_key(id)
                && !state.incoming_blocks(*id)
        })
        .collect()
}

impl DaemonState {
    /// True when `id` is a backend item this identity's own backend lists.
    /// Such items are authorized by the backend and never registered in state.
    pub(super) async fn is_backend_item(
        &self,
        runtime: &IdentityRuntime,
        id: Uuid,
    ) -> Result<bool> {
        Ok(runtime.source_of(id).await? == Some(Source::Backend))
    }
    fn target(&self, value: &str) -> Result<String> {
        if let Some((daemon, identity)) = value.split_once('/') {
            valid_identity(daemon)?;
            valid_identity(identity)?;
            if daemon == self.daemon_id {
                return self.target(identity);
            }
            bail!("target daemon is not configured");
        } else {
            valid_identity(value)?;
            if !self.identities.contains_key(value) {
                bail!("target identity is not configured");
            }
            Ok(value.to_owned())
        }
    }
    fn management(&self) -> Result<()> {
        if !self.has_durable_state() {
            bail!("agent management requires a configured durable state_store");
        }
        Ok(())
    }
    /// Discover newly added records without ever assigning one UUID to two
    /// configured identities. Missing or ambiguous ownership stays denied.
    pub(super) async fn register_discovered(&self, candidate: Option<Uuid>) -> Result<()> {
        if !self.has_durable_state() {
            return Ok(());
        }
        let current = self.coordination.load().await?;
        if candidate.is_some_and(|id| current.authorization.entries.contains_key(&id)) {
            return Ok(());
        }
        let mut candidates: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
        for (name, runtime) in &self.identities {
            // Shared-store records are owned only through durable state.
            if runtime.shared_mode {
                continue;
            }
            // Discovery reads only the local SOPS store. Backend items are
            // never registered as owned.
            let ids = if let Some(id) = candidate {
                if runtime.has_sops
                    && resolve_with_retry(|| runtime.local_resolve(id))
                        .await
                        .is_ok()
                {
                    vec![id]
                } else {
                    Vec::new()
                }
            } else {
                runtime
                    .local_list()
                    .await?
                    .into_iter()
                    .map(|meta| meta.id)
                    .collect()
            };
            for id in ids {
                candidates.entry(id).or_default().push(name.clone());
            }
        }
        // Only register IDs that were missing when this discovery pass began.
        // The credential scan happens outside the state lock, so a credential
        // that was already registered can be removed while we scan it. If we
        // carried that stale candidate into the update, the missing entry in
        // the newer state would look like a new discovery and resurrect it.
        let candidates = unregistered_discovery_candidates(&current, candidates);
        if candidates.is_empty() {
            return Ok(());
        }
        self.coordination
            .update_if_changed(&mut |state| {
                let mut changed = false;
                for (id, owners) in &candidates {
                    if owners.len() == 1
                        && !state.authorization.entries.contains_key(id)
                        && !state.incoming_blocks(*id)
                    {
                        state.authorization.register(*id, &owners[0])?;
                        changed = true;
                    }
                }
                Ok(changed)
            })
            .await?;
        Ok(())
    }
    async fn ensure_owner_registered(&self, identity: &str, id: Uuid) -> Result<()> {
        let current = self.coordination.load().await?;
        if let Some(entry) = current.authorization.entries.get(&id) {
            if entry.owner != identity {
                bail!("not authorized as owner");
            }
            return Ok(());
        }
        if current.incoming_blocks(id) {
            bail!("incoming transfer is not committed");
        }
        // Shared-store records are never assigned to whichever identity can decrypt them.
        if self
            .identities
            .get(identity)
            .is_some_and(|runtime| runtime.shared_mode)
        {
            bail!("credential needs one unambiguous owner or an explicit bootstrap owners mapping");
        }
        let mut owners = Vec::new();
        for (name, runtime) in &self.identities {
            if runtime.has_sops
                && resolve_with_retry(|| runtime.local_resolve(id))
                    .await
                    .is_ok()
            {
                owners.push(name.as_str());
            }
        }
        if owners != [identity] {
            bail!("credential needs one unambiguous owner or an explicit bootstrap owners mapping");
        }
        self.coordination
            .update_if_changed(&mut |state| {
                if let Some(entry) = state.authorization.entries.get(&id) {
                    if entry.owner != identity {
                        bail!("not authorized as owner");
                    }
                    return Ok(false);
                }
                if state.incoming_blocks(id) {
                    bail!("incoming transfer is not committed");
                }
                state.authorization.register(id, identity)?;
                Ok(true)
            })
            .await?;
        Ok(())
    }
    async fn local_record(
        &self,
        state: &CoordinationState,
        identity: &str,
        id: Uuid,
    ) -> Result<Option<CredentialRecord>> {
        let runtime = self
            .identities
            .get(identity)
            .context("unknown daemon identity")?;
        if self.is_backend_item(runtime, id).await? {
            return Ok(Some(runtime.resolve(id).await?));
        }
        if state.incoming_blocks(id)
            || (self.has_durable_state() && !state.authorization.entries.contains_key(&id))
        {
            return Ok(None);
        }
        let now = unix_seconds();
        if !state.owner_can_use(identity, id, now)
            && let Some(message) = owner_unavailable_message(state, identity, id, now)
        {
            bail!("{message}");
        }
        if state.owner_can_use(identity, id, now) {
            let runtime = self
                .identities
                .get(identity)
                .context("unknown daemon identity")?;
            match resolve_with_retry(|| runtime.resolve(id)).await {
                Ok(record) => return Ok(Some(record)),
                Err(_) => {
                    // The owner's ciphertext is present but could not be read or
                    // decrypted. That is a transient or local fault, not a missing
                    // credential. Answering None here produced the generic
                    // "not authorized" text for an owned, visible credential.
                    if runtime.local_has(id).await? {
                        bail!(STATE_UNAVAILABLE);
                    }
                }
            }
        }
        let Some(entry) = state.authorization.entries.get(&id) else {
            return Ok(None);
        };
        if !state
            .authorization
            .borrowed_credentials(identity, unix_seconds())
            .iter()
            .any(|(candidate, _)| *candidate == id)
        {
            return Ok(None);
        }
        let Some(owner) = self.identities.get(&entry.owner) else {
            return Ok(None);
        };
        let record = owner.resolve(id).await.context("credential unavailable")?;
        // Discovery is independent of a future HTTP URL. Validate the
        // request-time destination against the Grant only at execution.
        Ok(Some(record))
    }
    async fn local_list(
        &self,
        identity: &str,
    ) -> Result<(Vec<CredentialSummary>, Vec<&'static str>)> {
        let state = self.coordination.load().await?;
        let mut items = BTreeMap::new();
        let now = unix_seconds();
        let runtime = self
            .identities
            .get(identity)
            .context("unknown daemon identity")?;
        let merged = runtime.list().await?;
        let unavailable_sources = merged.unavailable_sources;
        for mut meta in merged.items {
            if meta.source.is_some() {
                // Backend items: the backend's policy decides who sees them.
                items.insert(meta.id, meta);
                continue;
            }
            if !self.has_durable_state() {
                if state.owner_can_use(identity, meta.id, now) {
                    items.insert(meta.id, meta);
                }
                continue;
            }
            // Only credentials registered in durable state under this
            // identity are the caller's; unregistered IDs stay hidden.
            let Some(entry) = state.authorization.entries.get(&meta.id) else {
                continue;
            };
            if entry.owner != identity {
                continue;
            }
            // Owners keep seeing credentials suspended by a loan or a
            // pending transfer; execution still fails with the owner
            // message, but discovery reports the loan that suspends them.
            meta.lent = entry
                .grants
                .values()
                .filter(|grant| {
                    !grant.revoked
                        && grant.epoch == entry.epoch
                        && now >= grant.issued_at
                        && now < grant.expires_at
                })
                .map(|grant| LentGrant {
                    grant_id: grant.id,
                    borrower: grant.borrower.clone(),
                    mode: grant.mode,
                    expires_at: grant.expires_at,
                })
                .collect();
            meta.pending_transfer = entry.pending.as_ref().map(|transfer| PendingTransferInfo {
                transfer_id: transfer.id,
                target: transfer.to.clone(),
            });
            if !state.owner_can_use(identity, meta.id, now) {
                meta.usable_as_owner = Some(false);
            }
            items.insert(meta.id, meta);
        }
        for (id, _) in state.authorization.borrowed_credentials(identity, now) {
            if let Some(record) = self.local_record(&state, identity, id).await? {
                let mut summary = record.summary();
                if let Some(entry) = state.authorization.entries.get(&id) {
                    summary.borrowed =
                        active_borrow_grant(entry, identity, now).map(|grant| BorrowedGrant {
                            grant_id: grant.id,
                            owner: entry.owner.clone(),
                            mode: grant.mode,
                            expires_at: grant.expires_at,
                        });
                }
                items.insert(id, summary);
            }
        }
        Ok((items.into_values().collect(), unavailable_sources))
    }
    /// Resolve a deployment snapshot while holding owner authorization.
    /// Both persistent rendering and ephemeral deploy use this same path.
    async fn render_authorized_deployment(
        &self,
        identity: &str,
        runtime: &IdentityRuntime,
        bindings: &[(String, Uuid)],
        template: &str,
        operation: ApprovalOp,
        target: &str,
    ) -> Result<Vec<u8>> {
        // Backend items are authorized by the identity's backend, not by state.
        let mut backend_ids: BTreeSet<Uuid> = BTreeSet::new();
        for (_, id) in bindings {
            if self.is_backend_item(runtime, *id).await? {
                backend_ids.insert(*id);
            }
        }
        for (_, id) in bindings {
            self.register_discovered(Some(*id)).await?;
        }
        let (mut records, epochs, observed_revision) = {
            let state = self.coordination.load().await?;
            let mut records = BTreeMap::new();
            let mut epochs = BTreeMap::new();
            for (_alias, id) in bindings {
                if !backend_ids.contains(id)
                    && self.has_durable_state()
                    && state.authorization.owner(*id) != Some(identity)
                {
                    bail!("deployment Credential is not owned by this identity");
                }
                if !backend_ids.contains(id) && !state.owner_can_use(identity, *id, unix_seconds())
                {
                    if let Some(message) =
                        owner_unavailable_message(&state, identity, *id, unix_seconds())
                    {
                        bail!("{message}");
                    }
                    bail!("deployment Credential unavailable during loan or transfer");
                }
                epochs.insert(*id, approval_epoch(&state, *id));
            }
            let observed_revision = state.revision;
            drop(state);
            for (alias, id) in bindings {
                let record = runtime
                    .resolve(*id)
                    .await
                    .context("deployment Credential unavailable")?;
                records.insert(alias.clone(), record);
            }
            (records, epochs, observed_revision)
        };
        let mut unique_records = BTreeMap::new();
        for record in records.values() {
            unique_records
                .entry(record.id)
                .or_insert_with(|| record.clone());
        }
        let deadline = self.approval.new_deadline();
        let mut tickets = BTreeMap::new();
        for record in unique_records.values() {
            let epoch = epochs.get(&record.id).copied().unwrap_or(0);
            if let Some(ticket) = self
                .require_approval(deadline, identity, record, operation, target, epoch)
                .await?
            {
                tickets.insert(record.id, ticket);
            }
        }
        if tickets.is_empty() {
            let latest_state = self.coordination.load().await?;
            if latest_state.revision != observed_revision {
                for (_, id) in bindings {
                    if !backend_ids.contains(id)
                        && self.has_durable_state()
                        && latest_state.authorization.owner(*id) != Some(identity)
                    {
                        bail!("deployment Credential is not owned by this identity");
                    }
                    if !backend_ids.contains(id)
                        && !latest_state.owner_can_use(identity, *id, unix_seconds())
                    {
                        if let Some(message) =
                            owner_unavailable_message(&latest_state, identity, *id, unix_seconds())
                        {
                            bail!("{message}");
                        }
                        bail!("deployment Credential unavailable during loan or transfer");
                    }
                }
            }
        } else {
            loop {
                let state = self.coordination.load().await?;
                let mut latest_epochs = BTreeMap::new();
                for (_, id) in bindings {
                    if !backend_ids.contains(id)
                        && self.has_durable_state()
                        && state.authorization.owner(*id) != Some(identity)
                    {
                        bail!("deployment Credential is not owned by this identity");
                    }
                    if !backend_ids.contains(id)
                        && !state.owner_can_use(identity, *id, unix_seconds())
                    {
                        if let Some(message) =
                            owner_unavailable_message(&state, identity, *id, unix_seconds())
                        {
                            bail!("{message}");
                        }
                        bail!("deployment Credential unavailable during loan or transfer");
                    }
                    latest_epochs.insert(*id, approval_epoch(&state, *id));
                }
                drop(state);
                let mut latest_records = BTreeMap::new();
                for (alias, id) in bindings {
                    let record = runtime
                        .resolve(*id)
                        .await
                        .context("deployment Credential unavailable")?;
                    latest_records.insert(alias.clone(), record);
                }
                let mut needs_approval = Vec::new();
                let mut checked_ids = std::collections::BTreeSet::new();
                for record in latest_records.values() {
                    if !checked_ids.insert(record.id) {
                        continue;
                    }
                    let epoch = latest_epochs.get(&record.id).copied().unwrap_or(0);
                    if record.approval.is_some()
                        && !tickets.get(&record.id).is_some_and(|ticket| {
                            self.approval.ticket_matches(
                                ticket,
                                identity,
                                record.id,
                                record.approval.as_ref(),
                                operation,
                                epoch,
                            )
                        })
                    {
                        needs_approval.push((record.clone(), epoch));
                    }
                }
                if needs_approval.is_empty() {
                    let mut consumed = true;
                    let mut consumed_ids = std::collections::BTreeSet::new();
                    for record in latest_records.values() {
                        if !consumed_ids.insert(record.id) {
                            continue;
                        }
                        if record.approval.is_some() {
                            let Some(ticket) = tickets.remove(&record.id) else {
                                consumed = false;
                                continue;
                            };
                            let epoch = latest_epochs.get(&record.id).copied().unwrap_or(0);
                            consumed &= self.approval.consume(
                                ticket,
                                identity,
                                record.id,
                                record.approval.as_ref(),
                                operation,
                                epoch,
                            );
                        } else {
                            tickets.remove(&record.id);
                        }
                    }
                    if consumed {
                        records = latest_records;
                        break;
                    }
                }
                for (record, epoch) in needs_approval {
                    if let Some(ticket) = self
                        .require_approval(deadline, identity, &record, operation, target, epoch)
                        .await?
                    {
                        tickets.insert(record.id, ticket);
                    } else {
                        tickets.remove(&record.id);
                    }
                }
                // A policy can be removed while approval is pending; use its
                // reread record without requiring a ticket on the next pass.
                if tickets.is_empty()
                    && latest_records
                        .values()
                        .all(|record| record.approval.is_none())
                {
                    records = latest_records;
                    break;
                }
            }
        }
        crate::deployment::render(template, &records)
    }

    async fn save_credential_record(
        &self,
        identity: &str,
        runtime: &IdentityRuntime,
        params: &Value,
        metadata_only: bool,
        expected_revision: Option<&str>,
        preapproved: Option<PreapprovedCredentialWrite>,
    ) -> Result<Value> {
        if params.get("approval").is_some()
            || params.get("requires_approval").is_some()
            || params.get("prompt").is_some()
        {
            return Err(ApprovalError::PolicyOwnerControlled.into());
        }
        let requested_id = params
            .get("id")
            .filter(|value| !value.is_null())
            .map(|value| {
                Uuid::parse_str(value.as_str().context("id must be a UUID string")?)
                    .context("invalid credential ID")
            })
            .transpose()?;
        // `location` is accepted only when creating: an existing credential
        // stays in the source where it lives.
        let location = match params.get("location").filter(|value| !value.is_null()) {
            None => None,
            Some(value) => Some(match value.as_str() {
                Some("local") => Source::Local,
                Some("backend") => Source::Backend,
                _ => bail!("location must be \"local\" or \"backend\""),
            }),
        };
        if location.is_some() && requested_id.is_some() {
            bail!("location applies only when creating a credential");
        }
        if requested_id.is_none() {
            match location {
                Some(Source::Local) if !runtime.has_sops => {
                    bail!("identity has no local store; use location backend")
                }
                Some(Source::Backend) if runtime.backend.is_none() => {
                    bail!("identity has no backend; use location local")
                }
                _ => {}
            }
        }
        // The write target. A backend item goes to the backend; a SOPS item,
        // or a create without a backend location, goes to the local store.
        let backend_target: Option<&ProcessBackend> = match requested_id {
            Some(id) => {
                if self.is_backend_item(runtime, id).await? {
                    runtime.backend.as_ref()
                } else {
                    None
                }
            }
            None => match location {
                Some(Source::Backend) => runtime.backend.as_ref(),
                Some(Source::Local) => None,
                None if runtime.has_sops => None,
                None => runtime.backend.as_ref(),
            },
        };
        // Backend items are authorized by the backend (its resolve succeeded),
        // so the SOPS ownership gates below are skipped for them.
        let backend_item = backend_target.is_some();
        let backend_capabilities = if let Some(backend) = backend_target {
            let capabilities = backend.capabilities().await?;
            if !capabilities.write {
                bail!("Backend does not support requested write operation");
            }
            Some(capabilities)
        } else {
            None
        };
        if backend_capabilities.is_some_and(|capabilities| {
            (expected_revision.is_some() || params.get("id").is_some_and(|id| !id.is_null()))
                && !capabilities.revision
        }) {
            bail!("Backend does not support requested write operation");
        }
        let requested_name = params
            .get("name")
            .filter(|value| !value.is_null())
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .context("name must be a string")
            })
            .transpose()?;
        let requested_description = params
            .get("description")
            .filter(|value| !value.is_null())
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .context("description must be a string")
            })
            .transpose()?;
        let requested_secret = params
            .get("secret")
            .filter(|value| !value.is_null())
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .context("secret must be a string")
            })
            .transpose()?;
        let requested_fields = params
            .get("fields")
            .filter(|value| !value.is_null())
            .map(|value| {
                serde_json::from_value::<BTreeMap<String, String>>(value.clone())
                    .context("fields must be an object of string values")
            })
            .transpose()?;
        if requested_fields
            .as_ref()
            .is_some_and(|fields| fields.keys().any(|name| name.trim().is_empty()))
        {
            bail!("credential field names must not be blank");
        }
        if let Some(id) = requested_id {
            self.register_discovered(Some(id)).await?;
            if requested_name.is_none()
                && requested_description.is_none()
                && requested_secret.is_none()
                && requested_fields.is_none()
            {
                bail!("update requires name, description, secret or fields");
            }
            let approval_operation = if metadata_only {
                ApprovalOp::UpdateMetadata
            } else {
                ApprovalOp::UpdateCredential
            };
            let preapproved = preapproved.filter(|approved| approved.id == id);
            let approval_target = if metadata_only {
                let mut changed = Vec::new();
                if requested_name.is_some() {
                    changed.push("name");
                }
                if requested_description.is_some() {
                    changed.push("description");
                }
                changed.join(", ")
            } else {
                let mut changed = Vec::new();
                if requested_secret.is_some() {
                    changed.push("secret");
                }
                if let Some(fields) = &requested_fields {
                    changed.extend(fields.keys().map(String::as_str));
                }
                if requested_name.is_some() {
                    changed.push("name");
                }
                if requested_description.is_some() {
                    changed.push("description");
                }
                changed.sort_unstable();
                changed.join(", ")
            };

            if let Some(backend) = backend_target {
                let current = self.coordination.load().await?;
                if current.incoming_blocks(id) {
                    bail!("credential is pending transfer; update after recovery");
                }
                if !backend_item
                    && self.has_durable_state()
                    && (current.authorization.owner(id) != Some(identity)
                        || !current.owner_can_use(identity, id, unix_seconds()))
                {
                    bail!("credential not owned or currently unavailable for updates");
                }
                let epoch = approval_epoch(&current, id);
                let observed_revision = current.revision;
                drop(current);
                let (mut record, revision) = backend.resolve_with_revision(id).await?;
                if record.approval.is_none() {
                    let expected = expected_revision
                        .or(revision.as_deref())
                        .context("external Backend rejected invalid credential data")?;
                    apply_credential_update(
                        &mut record,
                        &requested_name,
                        &requested_description,
                        &requested_secret,
                        &requested_fields,
                    )?;
                    let latest_state = self.coordination.load().await?;
                    if latest_state.revision != observed_revision {
                        if latest_state.incoming_blocks(id) {
                            bail!("credential is pending transfer; update after recovery");
                        }
                        if !backend_item
                            && self.has_durable_state()
                            && (latest_state.authorization.owner(id) != Some(identity)
                                || !latest_state.owner_can_use(identity, id, unix_seconds()))
                        {
                            bail!("credential not owned or currently unavailable for updates");
                        }
                    }
                    backend.upsert("update", &record, Some(expected)).await?;
                    return Ok(
                        json!({"operation": if metadata_only { "metadata_updated" } else { "updated" }, "credential":record.summary()}),
                    );
                }
                let preapproved_matches = preapproved.as_ref().is_some_and(|approved| {
                    approved.policy == *record.approval.as_ref().expect("present")
                        && approved.epoch == epoch
                });
                let deadline = self.approval.new_deadline();
                let mut approval = if !preapproved_matches {
                    self.require_approval(
                        deadline,
                        identity,
                        &record,
                        approval_operation,
                        &approval_target,
                        epoch,
                    )
                    .await?
                } else {
                    None
                };
                loop {
                    let current = self.coordination.load().await?;
                    if current.incoming_blocks(id) {
                        bail!("credential is pending transfer; update after recovery");
                    }
                    if !backend_item
                        && self.has_durable_state()
                        && (current.authorization.owner(id) != Some(identity)
                            || !current.owner_can_use(identity, id, unix_seconds()))
                    {
                        bail!("credential not owned or currently unavailable for updates");
                    }
                    let epoch = approval_epoch(&current, id);
                    let observed_revision = current.revision;
                    drop(current);
                    let (mut latest, revision) = backend.resolve_with_revision(id).await?;
                    if let Some(ticket) = approval.take() {
                        if !self.approval.consume(
                            ticket,
                            identity,
                            id,
                            latest.approval.as_ref(),
                            approval_operation,
                            epoch,
                        ) {
                            approval = self
                                .require_approval(
                                    deadline,
                                    identity,
                                    &latest,
                                    approval_operation,
                                    &approval_target,
                                    epoch,
                                )
                                .await?;
                            continue;
                        }
                    } else if latest.approval.is_some()
                        && !preapproved.as_ref().is_some_and(|approved| {
                            approved.policy == *latest.approval.as_ref().expect("present")
                                && approved.epoch == epoch
                        })
                    {
                        approval = self
                            .require_approval(
                                deadline,
                                identity,
                                &latest,
                                approval_operation,
                                &approval_target,
                                epoch,
                            )
                            .await?;
                        continue;
                    }
                    let expected = expected_revision
                        .or(revision.as_deref())
                        .context("external Backend rejected invalid credential data")?;
                    apply_credential_update(
                        &mut latest,
                        &requested_name,
                        &requested_description,
                        &requested_secret,
                        &requested_fields,
                    )?;
                    let latest_state = self.coordination.load().await?;
                    if latest_state.revision != observed_revision {
                        if latest_state.incoming_blocks(id) {
                            bail!("credential is pending transfer; update after recovery");
                        }
                        if !backend_item
                            && self.has_durable_state()
                            && (latest_state.authorization.owner(id) != Some(identity)
                                || !latest_state.owner_can_use(identity, id, unix_seconds()))
                        {
                            bail!("credential not owned or currently unavailable for updates");
                        }
                    }
                    backend.upsert("update", &latest, Some(expected)).await?;
                    return Ok(
                        json!({"operation": if metadata_only { "metadata_updated" } else { "updated" }, "credential":latest.summary()}),
                    );
                }
            }

            let current = self.coordination.load().await?;
            if current.incoming_blocks(id) {
                bail!("credential is pending transfer; update after recovery");
            }
            if !backend_item
                && self.has_durable_state()
                && (current.authorization.owner(id) != Some(identity)
                    || !current.owner_can_use(identity, id, unix_seconds()))
            {
                bail!("credential not owned or currently unavailable for updates");
            }
            let epoch = approval_epoch(&current, id);
            let observed_revision = current.revision;
            drop(current);
            let original = runtime.store.ciphertext(id).await?;
            let mut record = runtime.store.validate_bundle(id, &original).await?;
            if record.approval.is_none() {
                apply_credential_update(
                    &mut record,
                    &requested_name,
                    &requested_description,
                    &requested_secret,
                    &requested_fields,
                )?;
                let latest_state = self.coordination.load().await?;
                if latest_state.revision != observed_revision {
                    if latest_state.incoming_blocks(id) {
                        bail!("credential is pending transfer; update after recovery");
                    }
                    if !backend_item
                        && self.has_durable_state()
                        && (latest_state.authorization.owner(id) != Some(identity)
                            || !latest_state.owner_can_use(identity, id, unix_seconds()))
                    {
                        bail!("credential not owned or currently unavailable for updates");
                    }
                }
                runtime.store.replace_record(&original, &record).await?;
                return Ok(
                    json!({"operation": if metadata_only { "metadata_updated" } else { "updated" }, "credential":record.summary()}),
                );
            }
            let preapproved_matches = preapproved.as_ref().is_some_and(|approved| {
                approved.policy == *record.approval.as_ref().expect("present")
                    && approved.epoch == epoch
            });
            let deadline = self.approval.new_deadline();
            let mut approval = if !preapproved_matches {
                self.require_approval(
                    deadline,
                    identity,
                    &record,
                    approval_operation,
                    &approval_target,
                    epoch,
                )
                .await?
            } else {
                None
            };
            loop {
                let current = self.coordination.load().await?;
                if current.incoming_blocks(id) {
                    bail!("credential is pending transfer; update after recovery");
                }
                if !backend_item
                    && self.has_durable_state()
                    && (current.authorization.owner(id) != Some(identity)
                        || !current.owner_can_use(identity, id, unix_seconds()))
                {
                    bail!("credential not owned or currently unavailable for updates");
                }
                let epoch = approval_epoch(&current, id);
                let observed_revision = current.revision;
                drop(current);
                let original = runtime.store.ciphertext(id).await?;
                let mut latest = runtime.store.validate_bundle(id, &original).await?;
                if let Some(ticket) = approval.take() {
                    if !self.approval.consume(
                        ticket,
                        identity,
                        id,
                        latest.approval.as_ref(),
                        approval_operation,
                        epoch,
                    ) {
                        approval = self
                            .require_approval(
                                deadline,
                                identity,
                                &latest,
                                approval_operation,
                                &approval_target,
                                epoch,
                            )
                            .await?;
                        continue;
                    }
                } else if latest.approval.is_some()
                    && !preapproved.as_ref().is_some_and(|approved| {
                        approved.policy == *latest.approval.as_ref().expect("present")
                            && approved.epoch == epoch
                    })
                {
                    approval = self
                        .require_approval(
                            deadline,
                            identity,
                            &latest,
                            approval_operation,
                            &approval_target,
                            epoch,
                        )
                        .await?;
                    continue;
                }
                apply_credential_update(
                    &mut latest,
                    &requested_name,
                    &requested_description,
                    &requested_secret,
                    &requested_fields,
                )?;
                let latest_state = self.coordination.load().await?;
                if latest_state.revision != observed_revision {
                    if latest_state.incoming_blocks(id) {
                        bail!("credential is pending transfer; update after recovery");
                    }
                    if !backend_item
                        && self.has_durable_state()
                        && (latest_state.authorization.owner(id) != Some(identity)
                            || !latest_state.owner_can_use(identity, id, unix_seconds()))
                    {
                        bail!("credential not owned or currently unavailable for updates");
                    }
                }
                runtime.store.replace_record(&original, &latest).await?;
                return Ok(
                    json!({"operation": if metadata_only { "metadata_updated" } else { "updated" }, "credential":latest.summary()}),
                );
            }
        } else {
            let name = requested_name.context("create requires a name")?;
            let secret = requested_secret.unwrap_or_default();
            let fields = requested_fields.unwrap_or_default();
            let record = CredentialRecord {
                id: Uuid::new_v4(),
                name,
                description: requested_description.unwrap_or_default(),
                base_url: String::new(),
                allowed_headers: Vec::new(),
                prefix: String::new(),
                allow_http: None,
                http_policy: Default::default(),
                approval: None,
                secret,
                fields,
            };
            if let Some(backend) = backend_target {
                crate::http::validate_credential(&record)?;
                // Backend items are never registered as owned in CredInject state.
                backend.upsert("create", &record, None).await?;
                return Ok(json!({"operation":"created", "credential":record.summary()}));
            }
            runtime.store.add(&record, &[]).await?;
            if self.has_durable_state()
                && let Err(error) = self
                    .coordination
                    .update_if_changed(&mut |state| {
                        if let Some(existing) = state.authorization.entries.get(&record.id) {
                            if existing.owner == identity {
                                return Ok(false);
                            }
                            bail!("already registered");
                        }
                        state.authorization.register(record.id, identity)?;
                        Ok(true)
                    })
                    .await
            {
                if let Ok(encrypted) = runtime.store.ciphertext(record.id).await {
                    let _ = runtime.store.remove_if_matches(record.id, &encrypted).await;
                }
                return Err(error.context("failed to persist credential ownership"));
            }
            Ok(json!({"operation":"created", "credential":record.summary()}))
        }
    }

    async fn preflight_external_save_output(
        &self,
        runtime: &IdentityRuntime,
        save: &crate::deployment::SaveDeploymentOutput,
    ) -> Result<Option<String>> {
        let Some(id_text) = &save.credential_id else {
            return Ok(None);
        };
        let id = Uuid::parse_str(id_text).context("invalid credential ID")?;
        // Only a backend item is pre-read here; a SOPS target is checked by
        // save_credential_record under the normal state gates.
        if !self.is_backend_item(runtime, id).await? {
            return Ok(None);
        }
        let Some(backend) = &runtime.backend else {
            return Ok(None);
        };
        let capabilities = backend.capabilities().await?;
        if !capabilities.write || !capabilities.revision {
            bail!("Backend does not support requested write operation");
        }
        let (_, revision) = match backend.resolve_with_revision(id).await {
            Ok(resolved) => resolved,
            Err(_) => return Ok(None),
        };
        revision
            .map(Some)
            .context("external Backend rejected invalid credential data")
    }

    pub(super) async fn approve_save_output_update(
        &self,
        identity: &str,
        runtime: &IdentityRuntime,
        save: &crate::deployment::SaveDeploymentOutput,
    ) -> Result<Option<PreapprovedCredentialWrite>> {
        let Some(id_text) = &save.credential_id else {
            return Ok(None);
        };
        let id = Uuid::parse_str(id_text).context("invalid credential ID")?;
        // A transient registration failure is an operation error, never
        // "no approval needed" and never an approval decision. The agent sees
        // only a fixed message, never the underlying error chain.
        self.register_discovered(Some(id))
            .await
            .map_err(|_| anyhow::anyhow!(STATE_UNAVAILABLE))?;
        // Backend items skip the SOPS ownership gates below.
        let backend_item = self.is_backend_item(runtime, id).await?;
        let deadline = self.approval.new_deadline();
        let mut target_fields = save.fields.clone();
        target_fields.sort();
        let target = format!("update fields: {}", target_fields.join(", "));
        let (mut record, mut epoch) = {
            let current = self.coordination.load().await?;
            if current.incoming_blocks(id)
                || (!backend_item
                    && self.has_durable_state()
                    && (current.authorization.owner(id) != Some(identity)
                        || !current.owner_can_use(identity, id, unix_seconds())))
            {
                // A save target is independent of the credential used to run
                // the command. Let an authorized command finish, then let
                // save_credential_record return the normal write denial.
                return Ok(None);
            }
            let epoch = approval_epoch(&current, id);
            drop(current);
            let record = match runtime.resolve(id).await {
                Ok(record) => record,
                Err(_) => return Ok(None),
            };
            (record, epoch)
        };
        loop {
            if record.approval.is_none() {
                return Ok(None);
            }
            let operation = ApprovalOp::UpdateCredential;
            let ticket = self
                .require_approval(deadline, identity, &record, operation, &target, epoch)
                .await?
                .expect("flagged credential returns an approval ticket");
            let current = self.coordination.load().await?;
            if current.incoming_blocks(id)
                || (!backend_item
                    && self.has_durable_state()
                    && (current.authorization.owner(id) != Some(identity)
                        || !current.owner_can_use(identity, id, unix_seconds())))
            {
                bail!("credential not owned or currently unavailable for updates");
            }
            let latest_epoch = approval_epoch(&current, id);
            drop(current);
            let latest = match runtime.resolve(id).await {
                Ok(latest) => latest,
                Err(_) => return Ok(None),
            };
            if self.approval.consume(
                ticket,
                identity,
                id,
                latest.approval.as_ref(),
                operation,
                latest_epoch,
            ) {
                return Ok(latest
                    .approval
                    .clone()
                    .map(|policy| PreapprovedCredentialWrite {
                        id,
                        policy,
                        epoch: latest_epoch,
                    }));
            }
            record = latest;
            epoch = latest_epoch;
        }
    }

    /// Owning identity of every credential in the daemon's authorization state.
    pub(crate) async fn cli_owner_map(&self) -> Result<std::collections::BTreeMap<Uuid, String>> {
        let state = self.coordination.load().await?;
        Ok(state
            .authorization
            .entries
            .iter()
            .map(|(id, entry)| (*id, entry.owner.clone()))
            .collect())
    }

    pub(crate) async fn cli_list_credentials(
        &self,
        identity: &str,
    ) -> Result<Vec<CredentialSummary>> {
        let runtime = self
            .identities
            .get(identity)
            .context("unknown daemon identity")?;
        let items = runtime.list().await?.items;
        let owners = self.cli_owner_map().await?;
        if !runtime.shared_mode {
            return Ok(items
                .into_iter()
                .map(|mut item| {
                    item.owner = owners.get(&item.id).cloned();
                    item
                })
                .collect());
        }
        // Shared store: show only credentials durably owned by this identity.
        let mut visible = Vec::new();
        let mut unowned = 0usize;
        for mut item in items {
            if item.source.is_some() {
                // Backend items are visible by the backend's policy.
                visible.push(item);
                continue;
            }
            match owners.get(&item.id) {
                Some(owner) if owner == identity => {
                    item.owner = Some(owner.clone());
                    visible.push(item)
                }
                Some(_) => {}
                None => unowned += 1,
            }
        }
        if unowned > 0 {
            eprintln!(
                "{unowned} credential(s) in the shared store have no registered owner and are hidden"
            );
        }
        Ok(visible)
    }

    /// Trusted local CLI removal keeps the terminal confirmation in the CLI
    /// and shares the same revision/CAS and coordination cleanup path as MCP.
    pub(crate) async fn remove_credential_from_cli(
        &self,
        identity: &str,
        id: Uuid,
    ) -> Result<Value> {
        let runtime = self
            .identities
            .get(identity)
            .context("unknown daemon identity")?;
        self.remove_credential(identity, runtime, id, false).await
    }

    async fn removal_snapshot(
        runtime: &IdentityRuntime,
        id: Uuid,
        backend_item: bool,
    ) -> Result<CredentialRemovalSnapshot> {
        if let Some(backend) = runtime.backend.as_ref().filter(|_| backend_item) {
            let (record, revision) = backend.resolve_with_revision(id).await?;
            let revision =
                revision.context("Backend does not support requested write operation")?;
            return Ok(CredentialRemovalSnapshot {
                record,
                revision: Some(revision),
                encrypted: None,
            });
        }
        let encrypted = runtime.store.ciphertext(id).await?;
        let record = runtime.store.validate_bundle(id, &encrypted).await?;
        Ok(CredentialRemovalSnapshot {
            record,
            revision: None,
            encrypted: Some(encrypted),
        })
    }

    fn check_delete_state(
        &self,
        state: &CoordinationState,
        identity: &str,
        id: Uuid,
        backend_item: bool,
    ) -> Result<()> {
        if !backend_item
            && self.has_durable_state()
            && state.authorization.owner(id) != Some(identity)
        {
            bail!(DELETE_NOT_AUTHORIZED);
        }
        let has_pending_transfer = state
            .authorization
            .entries
            .get(&id)
            .is_some_and(|entry| entry.pending.is_some())
            || state.incoming_blocks(id)
            || state.outgoing.values().any(|transfer| {
                transfer.credential_id == id
                    && matches!(
                        transfer.phase,
                        TransferPhase::Prepared | TransferPhase::Cancelling
                    )
            });
        if has_pending_transfer {
            bail!(DELETE_PENDING_TRANSFER);
        }
        if state.active_loan(id, unix_seconds()) {
            bail!(DELETE_ACTIVE_LOAN);
        }
        Ok(())
    }

    async fn require_delete_confirmation(
        &self,
        deadline: tokio::time::Instant,
        identity: &str,
        record: &CredentialRecord,
        epoch: u64,
    ) -> Result<()> {
        // Delete is a one-shot decision. Even a stored window policy selects
        // the same dialog/UAC level but never grants a reusable window.
        let prompt_level = record
            .approval
            .as_ref()
            .map(|policy| policy.prompt)
            .unwrap_or(ApprovalPromptLevel::Dialog);
        let prompt_policy = ApprovalPolicy::every_use().with_prompt(prompt_level);
        self.approval
            .confirm_until(
                deadline,
                identity,
                record.id,
                &record.name,
                Some(&prompt_policy),
                ApprovalOp::Delete,
                &format!("Permanently delete this credential (ID {})", record.id),
                epoch,
            )
            .await?;
        Ok(())
    }

    async fn restore_removed_credential(
        runtime: &IdentityRuntime,
        id: Uuid,
        snapshot: &CredentialRemovalSnapshot,
    ) -> Result<()> {
        if let (Some(backend), None) = (&runtime.backend, &snapshot.encrypted) {
            backend.upsert("create", &snapshot.record, None).await?;
        } else if let Some(encrypted) = &snapshot.encrypted {
            runtime.store.import_bundle(id, encrypted).await?;
        }
        Ok(())
    }

    async fn remove_credential(
        &self,
        identity: &str,
        runtime: &IdentityRuntime,
        id: Uuid,
        prompt_owner: bool,
    ) -> Result<Value> {
        if prompt_owner {
            self.management()?;
        }
        self.register_discovered(Some(id))
            .await
            .map_err(|_| anyhow::anyhow!(STATE_UNAVAILABLE))?;
        // Delete follows the item's own source. Backend items skip the SOPS
        // ownership checks; the approval gate below still applies.
        let backend_item = self.is_backend_item(runtime, id).await?;

        let deadline = self.approval.new_deadline();
        let (mut snapshot, mut epoch) = {
            let state = self.coordination.load().await?;
            self.check_delete_state(&state, identity, id, backend_item)?;
            let epoch = approval_epoch(&state, id);
            drop(state);
            if let Some(backend) = runtime.backend.as_ref().filter(|_| backend_item) {
                let capabilities = backend.capabilities().await?;
                if !capabilities.write || !capabilities.revision {
                    bail!("Backend does not support requested write operation");
                }
            }
            let snapshot = Self::removal_snapshot(runtime, id, backend_item).await?;
            (snapshot, epoch)
        };

        loop {
            if prompt_owner {
                self.require_delete_confirmation(deadline, identity, &snapshot.record, epoch)
                    .await?;
            }

            let latest_state = self.coordination.load().await?;
            self.check_delete_state(&latest_state, identity, id, backend_item)?;
            let latest_epoch = approval_epoch(&latest_state, id);
            drop(latest_state);
            let latest = Self::removal_snapshot(runtime, id, backend_item).await?;
            let old_prompt = snapshot
                .record
                .approval
                .as_ref()
                .map(|policy| policy.prompt)
                .unwrap_or(ApprovalPromptLevel::Dialog);
            let latest_prompt = latest
                .record
                .approval
                .as_ref()
                .map(|policy| policy.prompt)
                .unwrap_or(ApprovalPromptLevel::Dialog);
            if prompt_owner
                && (snapshot.record.name != latest.record.name
                    || old_prompt != latest_prompt
                    || epoch != latest_epoch)
            {
                snapshot = latest;
                epoch = latest_epoch;
                continue;
            }
            // An owner prompt approves the exact snapshot that was shown. Keep
            // its backend revision/ciphertext as the CAS token: if any other
            // record content changed while the prompt was open, removal must
            // fail instead of silently deleting the unseen edit. Trusted CLI
            // removal has no approval prompt, so it can use the latest view.
            if !prompt_owner {
                snapshot = latest;
            }

            if let Some(backend) = runtime.backend.as_ref().filter(|_| backend_item) {
                backend
                    .remove(
                        id,
                        snapshot
                            .revision
                            .as_deref()
                            .context("Backend does not support requested write operation")?,
                    )
                    .await?;
            } else {
                runtime
                    .store
                    .remove_if_matches(
                        id,
                        snapshot
                            .encrypted
                            .as_deref()
                            .context("credential changed; current value was preserved")?,
                    )
                    .await?;
            }

            if let Err(error) = self
                .coordination
                .update(|state| {
                    self.check_delete_state(state, identity, id, backend_item)?;
                    if prompt_owner && approval_epoch(state, id) != epoch {
                        bail!("credential changed; current value was preserved");
                    }
                    state.authorization.entries.remove(&id);
                    state
                        .outgoing
                        .retain(|_, transfer| transfer.credential_id != id);
                    state
                        .incoming
                        .retain(|_, transfer| transfer.credential_id != id);
                    Ok(())
                })
                .await
            {
                let restore = Self::restore_removed_credential(runtime, id, &snapshot).await;
                return match restore {
                    Ok(()) => {
                        let message = error.to_string();
                        if matches!(
                            message.as_str(),
                            DELETE_NOT_AUTHORIZED
                                | DELETE_PENDING_TRANSFER
                                | DELETE_ACTIVE_LOAN
                                | "credential changed; current value was preserved"
                        ) {
                            Err(error)
                        } else {
                            Err(error.context("failed to persist credential deletion state"))
                        }
                    }
                    Err(restore_error) => Err(error.context(format!(
                        "failed to persist credential deletion state and restore the record: {restore_error}"
                    ))),
                };
            }

            // Audit first: a failure in the approval gate's shared-store clear
            // still leaves an audit record of the durable removal.
            self.record_credential_deleted_audit(identity, id, &snapshot.record.name);
            self.approval.clear_credential(id)?;
            return Ok(json!({
                "operation":"deleted",
                "credential":{
                    "id":id,
                    "name":snapshot.record.name,
                    "description":snapshot.record.description,
                }
            }));
        }
    }

    pub(crate) async fn perform(
        &self,
        identity: &str,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let runtime = self
            .identities
            .get(identity)
            .context("unknown daemon identity")?;
        match method {
            "list_credentials" => {
                self.register_discovered(None).await?;
                let (mut items, unavailable_sources) = self.local_list(identity).await?;
                items.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
                let mut reply = json!({"credentials":items});
                if !unavailable_sources.is_empty() {
                    reply["unavailable_sources"] = json!(unavailable_sources);
                }
                Ok(reply)
            }
            "describe_credential" => {
                let id = uuid(&params, "id")?;
                self.register_discovered(Some(id)).await?;
                let state = self.coordination.load().await?;
                let mut metadata = self
                    .local_record(&state, identity, id)
                    .await?
                    .context(unavailable_hint(identity))?
                    .description();
                if let Some(entry) = state.authorization.entries.get(&id) {
                    metadata.borrowed =
                        active_borrow_grant(entry, identity, unix_seconds()).map(|grant| {
                            BorrowedGrant {
                                grant_id: grant.id,
                                owner: entry.owner.clone(),
                                mode: grant.mode,
                                expires_at: grant.expires_at,
                            }
                        });
                }
                Ok(serde_json::to_value(metadata)?)
            }
            "write_credential_file" => {
                let input: crate::deployment::WriteCredentialFile =
                    serde_json::from_value(params).context("invalid deployment render request")?;
                let bindings = crate::deployment::validate_bindings(&input)?;
                // Template and output paths are on the configured Core/Daemon
                // filesystem; the Agent never receives the rendered secret.
                let template = crate::deployment::read_template(&input)?;
                let result = self
                    .render_authorized_deployment(
                        identity,
                        runtime,
                        &bindings,
                        &template,
                        ApprovalOp::WriteCredentialFile,
                        &format!("write a plaintext file to {}", input.output_path),
                    )
                    .await?;
                crate::deployment::write_output(&input, &result)?;
                Ok(json!({
                    "operation":"rendered",
                    "output_path": input.output_path,
                    "bytes_written": result.len(),
                    "credential_bindings": bindings.len(),
                    "plaintext_file": true,
                }))
            }
            "run_with_credentials" => {
                let input: crate::deployment::RunWithCredentials =
                    serde_json::from_value(params).context("invalid deployment command request")?;
                crate::deployment::validate_run_command(&input)?;
                let request = crate::deployment::WriteCredentialFile {
                    template: input.template.clone(),
                    template_path: input.template_path.clone(),
                    // Reuse template/output identity checks for persistent
                    // runs, so a secret file cannot overwrite its template.
                    output_path: input
                        .output_path
                        .clone()
                        .unwrap_or_else(|| "<ephemeral-run>".into()),
                    credentials: input.credentials.clone(),
                    overwrite: false,
                    file_mode: None,
                };
                let bindings = crate::deployment::validate_bindings(&request)?;
                let template = crate::deployment::read_template(&request)?;
                let preapproved_save = if let Some(save) = &input.save_output {
                    self.approve_save_output_update(identity, runtime, save)
                        .await?
                } else {
                    None
                };
                // Capture the target revision before binding resolution and rendering.
                // Any intervening edit then fails the later CAS write.
                let pre_revision = if let Some(save) = &input.save_output {
                    self.preflight_external_save_output(runtime, save).await?
                } else {
                    None
                };
                let bytes = self
                    .render_authorized_deployment(
                        identity,
                        runtime,
                        &bindings,
                        &template,
                        ApprovalOp::RunCommand,
                        &format!("run {} with {} arguments", input.program, input.args.len()),
                    )
                    .await?;
                let (mut reply, captured) =
                    crate::deployment::run_with_credentials(&input, &bytes).await?;
                if let (Some(save), Some(captured)) = (&input.save_output, captured) {
                    if let Some(reason) = captured.error {
                        reply["saved_fields"] = json!([]);
                        reply["save_output_error"] = json!(reason);
                    } else {
                        let fields: BTreeMap<String, String> =
                            captured.fields.iter().cloned().collect();
                        let save_params = if let Some(id) = &save.credential_id {
                            json!({"id": id, "secret": fields.get("secret"),
                                "fields": fields.iter().filter(|(name, _)| name.as_str() != "secret")
                                    .map(|(name, value)| (name.clone(), value.clone()))
                                    .collect::<BTreeMap<_, _>>()})
                        } else {
                            let create = save.create.as_ref().expect("validated create");
                            json!({"name": create.name, "description": create.description, "secret": fields.get("secret").cloned().unwrap_or_default(),
                                "fields": fields.iter().filter(|(name, _)| name.as_str() != "secret").map(|(k,v)|(k.clone(),v.clone())).collect::<BTreeMap<_,_>>()})
                        };
                        match self
                            .save_credential_record(
                                identity,
                                runtime,
                                &save_params,
                                false,
                                pre_revision.as_deref(),
                                preapproved_save,
                            )
                            .await
                        {
                            Ok(saved) => {
                                reply["saved_fields"] = json!(
                                    captured
                                        .fields
                                        .iter()
                                        .map(|(name, _)| name)
                                        .collect::<Vec<_>>()
                                );
                                reply["credential_id"] = saved["credential"]["id"].clone();
                            }
                            Err(error) => {
                                reply["saved_fields"] = json!([]);
                                let reason = save_output_error(&error);
                                if matches!(
                                    reason,
                                    "credential changed while updating; refusing to overwrite a concurrent edit"
                                        | "credential already exists"
                                ) {
                                    reply["ok"] = json!(false);
                                }
                                reply["save_output_error"] = json!(reason);
                            }
                        }
                    }
                }
                Ok(reply)
            }
            "http_request" => {
                let input: HttpRequest = serde_json::from_value(params)?;
                let id = Uuid::parse_str(&input.credential_id)?;
                self.register_discovered(Some(id)).await?;
                let (mut record, mut executor, mut epoch, observed_revision) = {
                    let state = self.coordination.load().await?;
                    let record = self
                        .local_record(&state, identity, id)
                        .await?
                        .context(unavailable_hint(identity))?;
                    if let Some(owner) = state.authorization.owner(id)
                        && owner != identity
                        && state
                            .authorization
                            .authorized_borrow_owner(
                                identity,
                                id,
                                "http_request",
                                "",
                                unix_seconds(),
                            )
                            .is_none()
                    {
                        bail!("credential loan is no longer authorized");
                    }
                    let executor = state
                        .authorization
                        .owner(id)
                        .and_then(|owner| self.identities.get(owner))
                        .unwrap_or(runtime)
                        .http
                        .clone();
                    let epoch = approval_epoch(&state, id);
                    let observed_revision = state.revision;
                    (record, executor, epoch, observed_revision)
                };
                if record.approval.is_none() {
                    let latest_state = self.coordination.load().await?;
                    if latest_state.revision != observed_revision {
                        if let Some(owner) = latest_state.authorization.owner(id)
                            && owner != identity
                            && latest_state
                                .authorization
                                .authorized_borrow_owner(
                                    identity,
                                    id,
                                    "http_request",
                                    "",
                                    unix_seconds(),
                                )
                                .is_none()
                        {
                            bail!("credential loan is no longer authorized");
                        }
                        record = self
                            .local_record(&latest_state, identity, id)
                            .await?
                            .context(unavailable_hint(identity))?;
                        executor = latest_state
                            .authorization
                            .owner(id)
                            .and_then(|owner| self.identities.get(owner))
                            .unwrap_or(runtime)
                            .http
                            .clone();
                    }
                } else {
                    let operation = ApprovalOp::HttpRequest;
                    let target = approval_http_target(input.url.as_deref().unwrap_or(""));
                    let deadline = self.approval.new_deadline();
                    let mut approval = self
                        .require_approval(deadline, identity, &record, operation, &target, epoch)
                        .await?;
                    loop {
                        let state = self.coordination.load().await?;
                        if state
                            .authorization
                            .owner(id)
                            .is_some_and(|owner| owner != identity)
                            && state
                                .authorization
                                .authorized_borrow_owner(
                                    identity,
                                    id,
                                    "http_request",
                                    "",
                                    unix_seconds(),
                                )
                                .is_none()
                        {
                            bail!("credential loan is no longer authorized");
                        }
                        let current = self
                            .local_record(&state, identity, id)
                            .await?
                            .context(unavailable_hint(identity))?;
                        let current_epoch = approval_epoch(&state, id);
                        if let Some(ticket) = approval.take() {
                            if !self.approval.consume(
                                ticket,
                                identity,
                                id,
                                current.approval.as_ref(),
                                operation,
                                current_epoch,
                            ) {
                                drop(state);
                                record = current;
                                epoch = current_epoch;
                                approval = self
                                    .require_approval(
                                        deadline, identity, &record, operation, &target, epoch,
                                    )
                                    .await?;
                                continue;
                            }
                        } else if current.approval.is_some() {
                            drop(state);
                            record = current;
                            epoch = current_epoch;
                            approval = self
                                .require_approval(
                                    deadline, identity, &record, operation, &target, epoch,
                                )
                                .await?;
                            continue;
                        }
                        executor = state
                            .authorization
                            .owner(id)
                            .and_then(|owner| self.identities.get(owner))
                            .unwrap_or(runtime)
                            .http
                            .clone();
                        record = current;
                        break;
                    }
                }
                // The authorized immutable snapshot may finish after a
                // later revocation. Slow upstream I/O must not hold the
                // global policy lock and block status or control changes.
                executor.execute_record(input, record).await
            }
            "save_credential" | "update_credential_metadata" => {
                if params.get("approval").is_some()
                    || params.get("requires_approval").is_some()
                    || params.get("prompt").is_some()
                {
                    return Err(ApprovalError::PolicyOwnerControlled.into());
                }
                let metadata_only = method == "update_credential_metadata";
                if metadata_only {
                    if params.get("secret").is_some() || params.get("fields").is_some() {
                        bail!("metadata update accepts only id, name and description");
                    }
                    if params.get("id").is_none() || params.get("id").is_some_and(Value::is_null) {
                        bail!("metadata update requires an existing credential ID");
                    }
                }
                return self
                    .save_credential_record(identity, runtime, &params, metadata_only, None, None)
                    .await;
            }
            "credential_delete" => {
                let id = uuid(&params, "credential_id")?;
                self.remove_credential(identity, runtime, id, true).await
            }
            "grant_create" => {
                self.management()?;
                let id = uuid(&params, "credential_id")?;
                if self.is_backend_item(runtime, id).await? {
                    bail!(BACKEND_GRANT_REFUSED);
                }
                let target = self.target(
                    params
                        .get("target")
                        .or_else(|| params.get("borrower"))
                        .and_then(Value::as_str)
                        .context("missing target")?,
                )?;
                let seconds = match params.get("duration_seconds") {
                    None => 1800,
                    Some(value) => value
                        .as_u64()
                        .context("grant duration must be an unsigned integer")?,
                };
                if seconds == 0 || seconds > 86400 {
                    bail!("grant duration must be 1..86400 seconds");
                }
                let mode = match params.get("mode") {
                    None => GrantMode::Exclusive,
                    Some(Value::String(mode)) => match mode.as_str() {
                        "exclusive" => GrantMode::Exclusive,
                        "shared" => GrantMode::Shared,
                        _ => bail!("grant mode must be exclusive or shared"),
                    },
                    Some(_) => bail!("grant mode must be a string"),
                };
                let mode_label = match mode {
                    GrantMode::Exclusive => "exclusive",
                    GrantMode::Shared => "shared",
                };
                self.ensure_owner_registered(identity, id).await?;
                let (record, epoch) = {
                    let current = self.coordination.load().await?;
                    let entry = current
                        .authorization
                        .entries
                        .get(&id)
                        .context("not authorized as owner")?;
                    if entry.owner != identity {
                        bail!("not authorized as owner");
                    }
                    if entry.pending.is_some() {
                        bail!("credential is pending transfer; update after recovery");
                    }
                    let epoch = approval_epoch(&current, id);
                    drop(current);
                    let record = runtime
                        .resolve(id)
                        .await
                        .context("owner cannot resolve credential")?;
                    (record, epoch)
                };
                let target_summary =
                    format!("borrower {target} for {seconds} seconds ({mode_label} loan)");
                if record.approval.is_none() {
                    let now = unix_seconds();
                    let expires = now.checked_add(seconds).context("invalid duration")?;
                    let (_, grant) = self
                        .coordination
                        .update(|state| {
                            let entry = state
                                .authorization
                                .entries
                                .get(&id)
                                .context("not authorized as owner")?;
                            if entry.owner != identity {
                                bail!("not authorized as owner");
                            }
                            if entry.pending.is_some() {
                                bail!("credential is pending transfer; update after recovery");
                            }
                            state.authorization.borrow(
                                identity,
                                id,
                                &target,
                                GrantScope::http_unrestricted(),
                                mode,
                                now,
                                expires,
                            )
                        })
                        .await?;
                    return Ok(
                        json!({"grant_id":grant,"credential_id":id,"borrower":target,"target":target,"mode":mode_label,"expires_at":expires}),
                    );
                }
                let deadline = self.approval.new_deadline();
                let mut approval = self
                    .require_approval(
                        deadline,
                        identity,
                        &record,
                        ApprovalOp::Lend,
                        &target_summary,
                        epoch,
                    )
                    .await?;
                loop {
                    self.ensure_owner_registered(identity, id).await?;
                    let current = self.coordination.load().await?;
                    let entry = current
                        .authorization
                        .entries
                        .get(&id)
                        .context("not authorized as owner")?;
                    if entry.owner != identity {
                        bail!("not authorized as owner");
                    }
                    if entry.pending.is_some() {
                        bail!("credential is pending transfer; update after recovery");
                    }
                    let current_epoch = approval_epoch(&current, id);
                    drop(current);
                    let latest = runtime
                        .resolve(id)
                        .await
                        .context("owner cannot resolve credential")?;
                    if let Some(ticket) = approval.take() {
                        if !self.approval.consume(
                            ticket,
                            identity,
                            id,
                            latest.approval.as_ref(),
                            ApprovalOp::Lend,
                            current_epoch,
                        ) {
                            approval = self
                                .require_approval(
                                    deadline,
                                    identity,
                                    &latest,
                                    ApprovalOp::Lend,
                                    &target_summary,
                                    current_epoch,
                                )
                                .await?;
                            continue;
                        }
                    } else if latest.approval.is_some() {
                        approval = self
                            .require_approval(
                                deadline,
                                identity,
                                &latest,
                                ApprovalOp::Lend,
                                &target_summary,
                                current_epoch,
                            )
                            .await?;
                        continue;
                    }
                    let now = unix_seconds();
                    let expires = now.checked_add(seconds).context("invalid duration")?;
                    let scope = GrantScope::http_unrestricted();
                    let mut issued_grant = None;
                    let mut epoch_changed = false;
                    self.coordination
                        .update_if_changed(&mut |state| {
                            let entry = state
                                .authorization
                                .entries
                                .get(&id)
                                .context("not authorized as owner")?;
                            if entry.owner != identity {
                                bail!("not authorized as owner");
                            }
                            if entry.pending.is_some() {
                                bail!("credential is pending transfer; update after recovery");
                            }
                            if approval_epoch(state, id) != current_epoch {
                                epoch_changed = true;
                                return Ok(false);
                            }
                            issued_grant = Some(state.authorization.borrow(
                                identity,
                                id,
                                &target,
                                scope.clone(),
                                mode,
                                now,
                                expires,
                            )?);
                            Ok(true)
                        })
                        .await?;
                    if epoch_changed {
                        continue;
                    }
                    let grant = issued_grant.expect("grant issued on commit");
                    return Ok(
                        json!({"grant_id":grant,"credential_id":id,"borrower":target,"target":target,"mode":mode_label,"expires_at":expires}),
                    );
                }
            }
            "grant_revoke" => {
                self.management()?;
                let id = uuid(&params, "credential_id")?;
                let grant = uuid(&params, "grant_id")?;
                self.coordination
                    .update(|state| state.authorization.revoke(identity, id, grant))
                    .await?;
                Ok(json!({"revoked":true,"credential_id":id,"grant_id":grant}))
            }
            "grant_release" => {
                self.management()?;
                let id = uuid(&params, "credential_id")?;
                let grant = uuid(&params, "grant_id")?;
                let now = unix_seconds();
                self.coordination
                    .update(|state| state.authorization.release(identity, id, grant, now))
                    .await
                    .map_err(|error| {
                        if error.chain().any(|cause| {
                            cause.to_string() == crate::authorization::RELEASE_UNAVAILABLE
                        }) {
                            anyhow::anyhow!("{}", unavailable_hint(identity))
                        } else {
                            error
                        }
                    })?;
                self.record_grant_release_audit(identity, id, grant);
                Ok(json!({"released":true,"credential_id":id,"grant_id":grant}))
            }
            "credential_status" => {
                self.credential_status(identity, uuid(&params, "credential_id")?)
                    .await
            }
            "list_identities" => self.list_identities(identity).await,
            "transfer_start" => {
                self.start_transfer(
                    identity,
                    uuid(&params, "credential_id")?,
                    field(&params, "target")?,
                )
                .await
            }
            "transfer_resume" => {
                self.resume_transfer(
                    identity,
                    uuid(&params, "credential_id")?,
                    uuid(&params, "transfer_id")?,
                )
                .await
            }
            "transfer_cancel" => {
                self.cancel_transfer(
                    identity,
                    uuid(&params, "credential_id")?,
                    uuid(&params, "transfer_id")?,
                )
                .await
            }
            _ => bail!("unknown daemon operation"),
        }
    }
    async fn credential_status(&self, identity: &str, id: Uuid) -> Result<Value> {
        self.management()?;
        let current = self.coordination.load().await?;
        let entry = current
            .authorization
            .entries
            .get(&id)
            .context(unavailable_hint(identity))?;
        let outgoing: Vec<_> = current
            .outgoing
            .values()
            .filter(|t| t.credential_id == id && t.owner == identity)
            .map(|t| t.public())
            .collect();
        let incoming:Vec<_>=current.incoming.values().filter(|t|t.credential_id==id&&t.target==identity).map(|t|json!({
            "transfer_id":t.transfer_id,"credential_id":t.credential_id,"source":t.source,"target":t.target,"phase":t.phase})).collect();
        let owner = entry.owner == identity;
        let now = unix_seconds();
        let grants: Vec<_> = entry
            .grants
            .values()
            .filter(|g| owner || g.borrower == identity)
            .map(|g| {
                json!({
                    "id": g.id,
                    "credential_id": g.credential_id,
                    "borrower": g.borrower,
                    "scope": g.scope,
                    "issued_at": g.issued_at,
                    "expires_at": g.expires_at,
                    "revoked": g.revoked,
                    "epoch": g.epoch,
                    "mode": g.mode,
                    "active": !g.revoked
                        && g.epoch == entry.epoch
                        && now >= g.issued_at
                        && now < g.expires_at,
                })
            })
            .collect();
        if !owner && outgoing.is_empty() && incoming.is_empty() && grants.is_empty() {
            bail!("{}", unavailable_hint(identity));
        }
        Ok(
            json!({"credential_id":id,"owner":entry.owner,"epoch":entry.epoch,"grants":grants,
            "pending_transfer":entry.pending,"outgoing_transfers":outgoing,"incoming_transfers":incoming,
            "usable_as_owner":current.owner_can_use(identity,id,now)}),
        )
    }
    async fn list_identities(&self, identity: &str) -> Result<Value> {
        self.management()?;
        let mut local: Vec<String> = self.identities.keys().cloned().collect();
        local.sort();
        Ok(json!({"identity":identity,"local":local}))
    }
    fn recipient_info(&self, target: &str) -> Result<Value> {
        valid_identity(target)?;
        let runtime = self
            .identities
            .get(target)
            .context("unknown transfer target")?;
        if !runtime.allow_transfers {
            bail!("target does not accept incoming transfers");
        }
        let recipient = runtime
            .recipient
            .as_ref()
            .context("target has no public age recipient")?;
        Ok(json!({"identity":target,"recipient":recipient}))
    }
    async fn transfer_call(
        &self,
        owner: &str,
        target: &str,
        method: &str,
        mut params: Value,
    ) -> Result<Value> {
        params["target"] = json!(target);
        match method {
            "recipient_info" => self.recipient_info(target),
            "transfer_prepare" => self.receive_prepare(owner, params).await,
            "transfer_commit" => self.receive_commit(owner, params).await,
            "transfer_cancel" => self.receive_cancel(owner, params).await,
            _ => bail!("invalid transfer operation"),
        }
    }
    /// Two SOPS identities are on one shared store when their canonical store
    /// and key files match. Transfers between them need no re-encryption.
    fn shares_store(&self, identity: &str, target: &str) -> bool {
        match (self.identities.get(identity), self.identities.get(target)) {
            (Some(source), Some(destination)) => {
                source.has_sops
                    && destination.has_sops
                    && source.store_key.is_some()
                    && source.store_key == destination.store_key
            }
            _ => false,
        }
    }
    /// Transfer between identities on one shared store, as one state transaction:
    /// owner, epoch and grants change together. The ciphertext is not read for
    /// re-encryption, written or removed, and no transfer record is created.
    async fn start_shared_transfer(&self, identity: &str, id: Uuid, target: &str) -> Result<Value> {
        if !self.identities[target].allow_transfers {
            bail!("target does not accept incoming transfers");
        }
        self.ensure_owner_registered(identity, id).await?;
        let deadline = self.approval.new_deadline();
        let mut approval = None;
        loop {
            self.ensure_owner_registered(identity, id).await?;
            let current = self.coordination.load().await?;
            let entry = current
                .authorization
                .entries
                .get(&id)
                .context("not authorized as owner")?;
            if entry.owner != identity {
                bail!("not authorized as owner");
            }
            if entry.pending.is_some() {
                bail!("transfer already pending; query status and resume or cancel it");
            }
            let current_epoch = approval_epoch(&current, id);
            drop(current);
            let runtime = &self.identities[identity];
            let original = runtime.store.ciphertext(id).await?;
            let record = runtime.store.validate_bundle(id, &original).await?;
            if record.approval.is_some() {
                let Some(approval_ticket) = approval.take() else {
                    approval = self
                        .require_approval(
                            deadline,
                            identity,
                            &record,
                            ApprovalOp::Transfer,
                            &format!("transfer to {target}"),
                            current_epoch,
                        )
                        .await?;
                    continue;
                };
                if !self.approval.consume(
                    approval_ticket,
                    identity,
                    id,
                    record.approval.as_ref(),
                    ApprovalOp::Transfer,
                    current_epoch,
                ) {
                    approval = self
                        .require_approval(
                            deadline,
                            identity,
                            &record,
                            ApprovalOp::Transfer,
                            &format!("transfer to {target}"),
                            current_epoch,
                        )
                        .await?;
                    continue;
                }
            }
            let mut epoch_changed = false;
            self.coordination
                .update_if_changed(&mut |next| {
                    let entry = next
                        .authorization
                        .entries
                        .get(&id)
                        .context("not authorized as owner")?;
                    if entry.owner != identity {
                        bail!("not authorized as owner");
                    }
                    if entry.pending.is_some() {
                        bail!("transfer already pending; query status and resume or cancel it");
                    }
                    if approval_epoch(next, id) != current_epoch {
                        epoch_changed = true;
                        return Ok(false);
                    }
                    // Same end state as receive_commit: new owner, next epoch, no grants.
                    let entry = next
                        .authorization
                        .entries
                        .get_mut(&id)
                        .context("not authorized as owner")?;
                    entry.owner = target.to_owned();
                    entry.epoch = entry
                        .epoch
                        .checked_add(1)
                        .context("ownership epoch overflow")?;
                    entry.grants.clear();
                    entry.pending = None;
                    Ok(true)
                })
                .await?;
            if epoch_changed {
                continue;
            }
            break;
        }
        self.record_transfer_audit(identity, id, "transfer_start", target);
        self.record_transfer_audit(identity, id, "transfer_commit", target);
        Ok(json!({
            "credential_id":id,"target":target,"phase":"complete","source_cleanup_pending":false
        }))
    }
    async fn start_transfer(&self, identity: &str, id: Uuid, target: &str) -> Result<Value> {
        self.management()?;
        let target = self.target(target)?;
        let source_runtime = self
            .identities
            .get(identity)
            .context("unknown daemon identity")?;
        if self.is_backend_item(source_runtime, id).await? {
            bail!(BACKEND_TRANSFER_REFUSED);
        }
        if !source_runtime.has_sops {
            bail!("external Backend cannot initiate SOPS ownership transfers");
        }
        if self
            .identities
            .get(&target)
            .is_some_and(|runtime| !runtime.has_sops)
        {
            bail!("external Backend cannot receive SOPS ownership transfers");
        }
        if target == identity {
            bail!("cannot transfer to self");
        }
        if self.shares_store(identity, &target) {
            return self.start_shared_transfer(identity, id, &target).await;
        }
        // Preserve the original unflagged path: establish ownership before
        // contacting the target, then reread the record once for transfer.
        self.ensure_owner_registered(identity, id).await?;
        {
            let current = self.coordination.load().await?;
            if current
                .authorization
                .entries
                .get(&id)
                .is_some_and(|entry| entry.pending.is_some())
            {
                bail!("transfer already pending; query status and resume or cancel it");
            }
        }
        let info = self
            .transfer_call(identity, &target, "recipient_info", json!({}))
            .await?;
        let recipient = field(&info, "recipient")?.to_owned();
        let ticket;
        let deadline = self.approval.new_deadline();
        let mut approval = None;
        loop {
            self.ensure_owner_registered(identity, id).await?;
            let current = self.coordination.load().await?;
            let entry = current
                .authorization
                .entries
                .get(&id)
                .context("not authorized as owner")?;
            if entry.owner != identity {
                bail!("not authorized as owner");
            }
            if entry.pending.is_some() {
                bail!("transfer already pending; query status and resume or cancel it");
            }
            let current_epoch = approval_epoch(&current, id);
            drop(current);
            let runtime = &self.identities[identity];
            let original = runtime.store.ciphertext(id).await?;
            let record = runtime.store.validate_bundle(id, &original).await?;
            if record.approval.is_some() {
                let Some(approval_ticket) = approval.take() else {
                    approval = self
                        .require_approval(
                            deadline,
                            identity,
                            &record,
                            ApprovalOp::Transfer,
                            &format!("transfer to {target}"),
                            current_epoch,
                        )
                        .await?;
                    continue;
                };
                if !self.approval.consume(
                    approval_ticket,
                    identity,
                    id,
                    record.approval.as_ref(),
                    ApprovalOp::Transfer,
                    current_epoch,
                ) {
                    approval = self
                        .require_approval(
                            deadline,
                            identity,
                            &record,
                            ApprovalOp::Transfer,
                            &format!("transfer to {target}"),
                            current_epoch,
                        )
                        .await?;
                    continue;
                }
            }
            let bundle = runtime
                .store
                .encrypt_record_for_recipient(&record, &recipient)
                .await?;
            let now = unix_seconds();
            let bundle_b64 = B64.encode(bundle);
            let original_b64 = B64.encode(original);
            let mut prepared_ticket = None;
            let mut epoch_changed = false;
            self.coordination
                .update_if_changed(&mut |next| {
                    let entry = next
                        .authorization
                        .entries
                        .get(&id)
                        .context("not authorized as owner")?;
                    if entry.owner != identity {
                        bail!("not authorized as owner");
                    }
                    if entry.pending.is_some() {
                        bail!("transfer already pending; query status and resume or cancel it");
                    }
                    if approval_epoch(next, id) != current_epoch {
                        epoch_changed = true;
                        return Ok(false);
                    }
                    let created_ticket = next.authorization.begin_transfer(
                        identity,
                        id,
                        &target,
                        now,
                        now + 3600,
                    )?;
                    next.outgoing.insert(
                        created_ticket,
                        OutgoingTransfer {
                            transfer_id: created_ticket,
                            credential_id: id,
                            owner: identity.into(),
                            target: target.clone(),
                            phase: TransferPhase::Prepared,
                            created_at: now,
                            bundle: bundle_b64.clone(),
                            original: original_b64.clone(),
                            cleanup_pending: false,
                        },
                    );
                    prepared_ticket = Some(created_ticket);
                    Ok(true)
                })
                .await?;
            if epoch_changed {
                continue;
            }
            ticket = prepared_ticket.expect("prepared transfer ticket");
            break;
        }
        self.resume_transfer(identity, id, ticket)
            .await
            .with_context(|| {
                format!("transfer {ticket} requires status/resume or pre-commit cancellation")
            })
    }
    async fn outgoing(&self, identity: &str, id: Uuid, ticket: Uuid) -> Result<OutgoingTransfer> {
        let current = self.coordination.load().await?;
        let Some(t) = current.outgoing.get(&ticket) else {
            // Shared-store transfers are one state step and never leave a ticket.
            if self
                .identities
                .get(identity)
                .is_some_and(|runtime| runtime.shared_mode)
            {
                bail!("no pending transfer");
            }
            bail!("transfer not found");
        };
        if t.owner != identity || t.credential_id != id {
            bail!("not authorized for this transfer");
        }
        Ok(t.clone())
    }
    async fn resume_transfer(&self, identity: &str, id: Uuid, ticket: Uuid) -> Result<Value> {
        self.management()?;
        let _transfer_operation = self.transfer_lock(ticket).await?;
        let mut transfer = self.outgoing(identity, id, ticket).await?;
        if transfer.phase == TransferPhase::Cancelled {
            bail!("transfer was cancelled");
        }
        if transfer.phase == TransferPhase::Cancelling {
            bail!("transfer cancellation was durably decided; retry cancel_transfer to finish it");
        }
        if transfer.phase == TransferPhase::Prepared {
            self.transfer_call(
                identity,
                &transfer.target,
                "transfer_prepare",
                json!({"credential_id":id,"transfer_id":ticket,"bundle":transfer.bundle}),
            )
            .await?;
            let original = self.identities[identity].store.ciphertext(id).await?;
            if original != B64.decode(&transfer.original)? {
                bail!("source credential changed; cancel this transfer and start again");
            }
            let target_clone = transfer.target.clone();
            let (committed, ()) = self
                .coordination
                .update(|next| {
                    let existing_phase = next
                        .outgoing
                        .get(&ticket)
                        .context("transfer not found")?
                        .phase;
                    if existing_phase != TransferPhase::Prepared {
                        bail!("transfer changed concurrently; query status before retrying");
                    }
                    next.authorization
                        .commit_verified_transfer(
                            identity,
                            id,
                            ticket,
                            &target_clone,
                            unix_seconds(),
                        )
                        .context("transfer expired or changed; cancel before starting again")?;
                    let entry = next.outgoing.get_mut(&ticket).expect("existing transfer");
                    entry.phase = TransferPhase::Committed;
                    entry.cleanup_pending = true;
                    // This durable commit is the irreversible ownership linearization
                    // point. The destination may only activate after it succeeds.
                    Ok(())
                })
                .await?;
            transfer = committed.outgoing[&ticket].clone();
        }
        // Delete only the exact captured old ciphertext; any independently
        // edited file is preserved, but remains fenced by durable ownership.
        if transfer.cleanup_pending {
            let original = B64.decode(&transfer.original)?;
            let clean = match self.identities[identity].store.ciphertext(id).await {
                Ok(bytes) if bytes == original => self.identities[identity]
                    .store
                    .remove_if_matches(id, &original)
                    .await
                    .is_ok(),
                Ok(_) => false,
                Err(_) => !self.identities[identity]
                    .store
                    .root()
                    .join("credentials")
                    .join(format!("{id}.json"))
                    .exists(),
            };
            let (updated, ()) = self
                .coordination
                .update(|next| {
                    let t = next
                        .outgoing
                        .get_mut(&ticket)
                        .context("transfer not found")?;
                    t.cleanup_pending = !clean;
                    if clean {
                        t.original.clear();
                    }
                    Ok(())
                })
                .await?;
            transfer = updated.outgoing[&ticket].clone();
        }
        if transfer.phase == TransferPhase::Committed {
            self.transfer_call(
                identity,
                &transfer.target,
                "transfer_commit",
                json!({"credential_id":id,"transfer_id":ticket}),
            )
            .await?;
            let (completed, ()) = self
                .coordination
                .update(|next| {
                    let t = next
                        .outgoing
                        .get_mut(&ticket)
                        .context("transfer not found")?;
                    t.phase = TransferPhase::Complete;
                    t.bundle.clear();
                    Ok(())
                })
                .await?;
            transfer = completed.outgoing[&ticket].clone();
        }
        Ok(transfer.public())
    }
    async fn cancel_transfer(&self, identity: &str, id: Uuid, ticket: Uuid) -> Result<Value> {
        self.management()?;
        let _transfer_operation = self.transfer_lock(ticket).await?;
        let mut transfer = self.outgoing(identity, id, ticket).await?;
        if transfer.phase == TransferPhase::Cancelled {
            return Ok(transfer.public());
        }
        if !matches!(
            transfer.phase,
            TransferPhase::Prepared | TransferPhase::Cancelling
        ) {
            bail!("committed transfer cannot be cancelled; resume to finish activation");
        }
        if transfer.phase == TransferPhase::Prepared {
            let (updated, ()) = self
                .coordination
                .update(|next| {
                    let entry = next
                        .outgoing
                        .get_mut(&ticket)
                        .context("transfer not found")?;
                    if !matches!(
                        entry.phase,
                        TransferPhase::Prepared | TransferPhase::Cancelling
                    ) {
                        bail!(
                            "committed transfer cannot be cancelled; resume to finish activation"
                        );
                    }
                    entry.phase = TransferPhase::Cancelling;
                    // Once a cancel request might reach the receiver, the sender must
                    // never decide to commit, even if the reply is lost or times out.
                    Ok(())
                })
                .await?;
            transfer = updated.outgoing[&ticket].clone();
        }
        self.transfer_call(
            identity,
            &transfer.target,
            "transfer_cancel",
            json!({"credential_id":id,"transfer_id":ticket}),
        )
        .await?;
        let (_, result) = self
            .coordination
            .update(|next| {
                if next
                    .outgoing
                    .get(&ticket)
                    .context("transfer not found")?
                    .phase
                    != TransferPhase::Cancelling
                {
                    bail!("transfer decision changed; cannot finish cancellation");
                }
                next.authorization.cancel_transfer(identity, id)?;
                let transfer = next.outgoing.get_mut(&ticket).expect("transfer exists");
                transfer.phase = TransferPhase::Cancelled;
                transfer.bundle.clear();
                transfer.original.clear();
                Ok(transfer.public())
            })
            .await?;
        Ok(result)
    }
    async fn receive_prepare(&self, source: &str, params: Value) -> Result<Value> {
        let id = uuid(&params, "credential_id")?;
        let ticket = uuid(&params, "transfer_id")?;
        let target = field(&params, "target")?;
        self.recipient_info(target)?;
        let encoded = field(&params, "bundle")?;
        if encoded.len() > 12 * 1024 * 1024 {
            bail!("transfer bundle too large");
        }
        let bundle = B64
            .decode(encoded)
            .context("invalid transfer bundle encoding")?;
        let current = self.coordination.load().await?;
        if let Some(t) = current.incoming.get(&ticket) {
            if t.source != source || t.target != target || t.credential_id != id {
                bail!("transfer ticket binding mismatch");
            }
            if t.phase == TransferPhase::Cancelled {
                bail!("transfer cancelled");
            }
            if t.phase == TransferPhase::Prepared && t.bundle != encoded {
                bail!("transfer payload changed");
            }
            return Ok(json!({"transfer_id":ticket,"phase":t.phase}));
        }
        if current.incoming_blocks(id) {
            bail!("another transfer is pending for this credential");
        }
        let local = current.outgoing.get(&ticket).is_some_and(|t| {
            t.owner == source
                && t.target == target
                && t.credential_id == id
                && t.phase == TransferPhase::Prepared
        });
        if let Some(entry) = current.authorization.entries.get(&id)
            && !local
            && entry.owner != source
        {
            bail!("credential ID belongs to another owner");
        }
        let destination_runtime = self.identities.get(target).context(
            "transfer target is not configured; restore its identity to finish recovery",
        )?;
        if !destination_runtime.has_sops {
            bail!("external Backend cannot receive a SOPS encrypted transfer");
        }
        let destination = &destination_runtime.store;
        let destination_path = destination
            .root()
            .join("credentials")
            .join(format!("{id}.json"));
        if destination_path.exists() {
            let same_source = local
                && self
                    .identities
                    .get(source)
                    .is_some_and(|r| r.store.root() == destination.root());
            if !same_source {
                bail!("destination credential already exists");
            }
        }
        drop(current);
        destination
            .validate_bundle(id, &bundle)
            .await
            .context("recipient could not verify the encrypted credential")?;
        let mut reply = json!({"transfer_id":ticket,"phase":"prepared"});
        self.coordination
            .update_if_changed(&mut |next| {
                if let Some(t) = next.incoming.get(&ticket) {
                    if t.source != source || t.target != target || t.credential_id != id {
                        bail!("transfer ticket binding mismatch");
                    }
                    if t.phase == TransferPhase::Cancelled {
                        bail!("transfer cancelled");
                    }
                    if t.phase == TransferPhase::Prepared && t.bundle != encoded {
                        bail!("transfer payload changed");
                    }
                    reply = json!({"transfer_id":ticket,"phase":t.phase});
                    return Ok(false);
                }
                if next.incoming_blocks(id) {
                    bail!("another transfer is pending for this credential");
                }
                let local = next.outgoing.get(&ticket).is_some_and(|t| {
                    t.owner == source
                        && t.target == target
                        && t.credential_id == id
                        && t.phase == TransferPhase::Prepared
                });
                if let Some(entry) = next.authorization.entries.get(&id)
                    && !local
                    && entry.owner != source
                {
                    bail!("credential ID belongs to another owner");
                }
                if destination_path.exists() {
                    let same_source = local
                        && self
                            .identities
                            .get(source)
                            .is_some_and(|r| r.store.root() == destination.root());
                    if !same_source {
                        bail!("destination credential already exists");
                    }
                }
                next.incoming.insert(
                    ticket,
                    IncomingTransfer {
                        transfer_id: ticket,
                        credential_id: id,
                        source: source.into(),
                        target: target.into(),
                        phase: TransferPhase::Prepared,
                        bundle: encoded.into(),
                    },
                );
                Ok(true)
            })
            .await?;
        Ok(reply)
    }
    async fn receive_commit(&self, source: &str, params: Value) -> Result<Value> {
        let id = uuid(&params, "credential_id")?;
        let ticket = uuid(&params, "transfer_id")?;
        let target = field(&params, "target")?;
        let transfer = {
            let current = self.coordination.load().await?;
            let transfer = current
                .incoming
                .get(&ticket)
                .context("transfer was not prepared")?
                .clone();
            if transfer.source != source
                || transfer.target != target
                || transfer.credential_id != id
            {
                bail!("transfer ticket binding mismatch");
            }
            if transfer.phase == TransferPhase::Complete {
                return Ok(json!({"transfer_id":ticket,"phase":"complete"}));
            }
            if transfer.phase != TransferPhase::Prepared {
                bail!("transfer was cancelled");
            }
            transfer
        };
        let bundle = B64.decode(&transfer.bundle)?;
        let target_runtime = self.identities.get(target).context(
            "transfer target is not configured; restore its identity to finish recovery",
        )?;
        if !target_runtime.has_sops {
            bail!(
                "transfer target Backend was replaced; restore the original SOPS target to resume"
            );
        }
        let destination = &target_runtime.store;
        // A crash after import but before state commit is safe: incoming_blocks
        // prevents all uses until this idempotent step is retried.
        let path = destination
            .root()
            .join("credentials")
            .join(format!("{id}.json"));
        if path.exists() {
            if destination.ciphertext(id).await? != bundle {
                bail!("destination changed before transfer activation");
            }
            destination.validate_bundle(id, &bundle).await?;
        } else {
            destination.import_bundle(id, &bundle).await?;
        }
        self.coordination
            .update_if_changed(&mut |next| {
                let current_phase = next
                    .incoming
                    .get(&ticket)
                    .context("transfer was not prepared")?
                    .phase;
                if current_phase == TransferPhase::Complete {
                    return Ok(false);
                }
                if current_phase != TransferPhase::Prepared {
                    bail!("transfer was cancelled");
                }
                let epoch = next
                    .authorization
                    .entries
                    .get(&id)
                    .map(|entry| {
                        entry
                            .epoch
                            .checked_add(1)
                            .context("ownership epoch overflow")
                    })
                    .transpose()?
                    .unwrap_or(0);
                next.authorization.entries.insert(
                    id,
                    OwnedEntry {
                        owner: target.into(),
                        epoch,
                        grants: BTreeMap::new(),
                        pending: None,
                    },
                );
                let t = next
                    .incoming
                    .get_mut(&ticket)
                    .expect("incoming transfer exists");
                t.phase = TransferPhase::Complete;
                t.bundle.clear();
                Ok(true)
            })
            .await?;
        Ok(json!({"transfer_id":ticket,"phase":"complete"}))
    }
    async fn receive_cancel(&self, source: &str, params: Value) -> Result<Value> {
        let id = uuid(&params, "credential_id")?;
        let ticket = uuid(&params, "transfer_id")?;
        let target = field(&params, "target")?;
        self.coordination
            .update_if_changed(&mut |next| {
                if let Some(t) = next.incoming.get(&ticket) {
                    if t.source != source || t.target != target || t.credential_id != id {
                        bail!("transfer ticket binding mismatch");
                    }
                    match t.phase {
                        TransferPhase::Prepared => {}
                        TransferPhase::Cancelled => return Ok(false),
                        _ => bail!("destination already activated this transfer"),
                    }
                } else {
                    // Creating a new tombstone still requires a configured accepting
                    // target. Discarding an already verified receipt needs no key or
                    // continuing permission to accept new transfers.
                    self.recipient_info(target)?;
                }
                next.incoming.insert(
                    ticket,
                    IncomingTransfer {
                        transfer_id: ticket,
                        credential_id: id,
                        source: source.into(),
                        target: target.into(),
                        phase: TransferPhase::Cancelled,
                        bundle: String::new(),
                    },
                );
                Ok(true)
            })
            .await?;
        Ok(json!({"transfer_id":ticket,"phase":"cancelled"}))
    }
}


