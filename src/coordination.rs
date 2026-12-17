//! Durable coordination records. Only the owning daemon writes this state.
//! Ciphertext prepared for a transfer is never visible in the credential store
//! until the source has durably fenced its former owner.
use crate::authorization::AuthorizationState;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferPhase {
    Prepared,
    Cancelling,
    Committed,
    Complete,
    Cancelled,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OutgoingTransfer {
    pub transfer_id: Uuid,
    pub credential_id: Uuid,
    pub owner: String,
    pub target: String,
    pub phase: TransferPhase,
    pub created_at: u64,
    /// Already encrypted to the recipient. Never included in public status.
    pub bundle: String,
    /// Exact old ciphertext, used for compare-before-delete cleanup.
    pub original: String,
    #[serde(default)]
    pub cleanup_pending: bool,
}
impl OutgoingTransfer {
    pub fn public(&self) -> Value {
        json!({"transfer_id":self.transfer_id,"credential_id":self.credential_id,
            "target":self.target,"phase":self.phase,"created_at":self.created_at,
            "source_cleanup_pending":self.cleanup_pending})
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IncomingTransfer {
    pub transfer_id: Uuid,
    pub credential_id: Uuid,
    pub source: String,
    pub target: String,
    pub phase: TransferPhase,
    /// Encrypted payload awaiting source commit. No decryptable store entry yet.
    pub bundle: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CoordinationState {
    pub version: u32,
    pub daemon_id: String,
    #[serde(default)]
    pub revision: u64,
    pub authorization: AuthorizationState,
    #[serde(default)]
    pub outgoing: BTreeMap<Uuid, OutgoingTransfer>,
    #[serde(default)]
    pub incoming: BTreeMap<Uuid, IncomingTransfer>,
}
impl CoordinationState {
    pub fn new(daemon_id: String) -> Self {
        Self {
            version: 1,
            daemon_id,
            revision: 0,
            authorization: AuthorizationState::default(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
        }
    }
    pub fn check(&self, daemon_id: &str) -> Result<()> {
        if self.version != 1 || self.daemon_id != daemon_id {
            bail!("daemon state version or identity mismatch");
        }
        self.authorization.check()?;
        for (ticket, transfer) in &self.outgoing {
            if *ticket != transfer.transfer_id
                || transfer.owner.is_empty()
                || transfer.target.is_empty()
            {
                bail!("invalid outgoing transfer state");
            }
            let entry = self
                .authorization
                .entries
                .get(&transfer.credential_id)
                .ok_or_else(|| anyhow::anyhow!("transfer credential missing from state"))?;
            if matches!(
                transfer.phase,
                TransferPhase::Prepared | TransferPhase::Cancelling
            ) && !entry
                .pending
                .as_ref()
                .is_some_and(|p| p.id == *ticket && p.to == transfer.target)
            {
                bail!("prepared transfer is not fenced");
            }
        }
        for (ticket, transfer) in &self.incoming {
            if *ticket != transfer.transfer_id
                || transfer.source.is_empty()
                || transfer.target.is_empty()
                || matches!(
                    transfer.phase,
                    TransferPhase::Committed | TransferPhase::Cancelling
                )
            {
                bail!("invalid incoming transfer state");
            }
        }
        Ok(())
    }
    pub fn incoming_blocks(&self, id: Uuid) -> bool {
        self.incoming
            .values()
            .any(|t| t.credential_id == id && t.phase == TransferPhase::Prepared)
    }
    /// Any active grant, exclusive or shared. Deletion is blocked while any
    /// loan is active because removal is permanent and would break borrowers.
    pub fn active_loan(&self, id: Uuid, now: u64) -> bool {
        self.authorization.entries.get(&id).is_some_and(|entry| {
            entry.grants.values().any(|g| {
                !g.revoked && g.epoch == entry.epoch && now >= g.issued_at && now < g.expires_at
            })
        })
    }
    /// Only exclusive loans suspend owner execution; shared loans run
    /// concurrently with the owner.
    pub fn active_exclusive_loan(&self, id: Uuid, now: u64) -> bool {
        self.authorization.entries.get(&id).is_some_and(|entry| {
            entry.grants.values().any(|g| {
                g.mode == crate::authorization::GrantMode::Exclusive
                    && !g.revoked
                    && g.epoch == entry.epoch
                    && now >= g.issued_at
                    && now < g.expires_at
            })
        })
    }
    pub fn owner_can_use(&self, identity: &str, id: Uuid, now: u64) -> bool {
        if self.incoming_blocks(id) {
            return false;
        }
        match self.authorization.entries.get(&id) {
            Some(entry) => {
                entry.owner == identity
                    && entry.pending.is_none()
                    && !self.active_exclusive_loan(id, now)
            }
            None => true,
        }
    }
}

