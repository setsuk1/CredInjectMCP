use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Opt-in HTTP restrictions. The default has no HTTPS or origin constraint;
/// these are operator policies, never API details required to save credentials.
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpPolicy {
    #[serde(default)]
    pub https_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_origins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    EveryUse,
    Window,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPromptLevel {
    #[default]
    Dialog,
    Uac,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPolicy {
    pub mode: ApprovalMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "is_dialog_prompt")]
    pub prompt: ApprovalPromptLevel,
}

fn is_dialog_prompt(prompt: &ApprovalPromptLevel) -> bool {
    *prompt == ApprovalPromptLevel::Dialog
}

impl ApprovalPolicy {
    pub fn every_use() -> Self {
        Self {
            mode: ApprovalMode::EveryUse,
            minutes: None,
            prompt: ApprovalPromptLevel::Dialog,
        }
    }

    pub fn window(minutes: u32) -> Self {
        Self {
            mode: ApprovalMode::Window,
            minutes: Some(minutes),
            prompt: ApprovalPromptLevel::Dialog,
        }
    }

    pub fn with_prompt(mut self, prompt: ApprovalPromptLevel) -> Self {
        self.prompt = prompt;
        self
    }
}

fn lenient_approval<'de, D>(deserializer: D) -> Result<Option<ApprovalPolicy>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    let Some(object) = value.as_object() else {
        return Ok(Some(
            ApprovalPolicy::every_use().with_prompt(ApprovalPromptLevel::Uac),
        ));
    };
    let prompt = match object.get("prompt") {
        None => ApprovalPromptLevel::Dialog,
        Some(serde_json::Value::String(value)) if value == "dialog" => ApprovalPromptLevel::Dialog,
        Some(serde_json::Value::String(value)) if value == "uac" => ApprovalPromptLevel::Uac,
        Some(_) => ApprovalPromptLevel::Uac,
    };
    let known_fields = object
        .keys()
        .all(|field| matches!(field.as_str(), "mode" | "minutes" | "prompt"));
    let policy = if known_fields {
        match object.get("mode").and_then(serde_json::Value::as_str) {
            Some("every_use") if !object.contains_key("minutes") => {
                Some(ApprovalPolicy::every_use())
            }
            Some("window") => object
                .get("minutes")
                .and_then(serde_json::Value::as_u64)
                .filter(|minutes| (1..=1440).contains(minutes))
                .map(|minutes| ApprovalPolicy::window(minutes as u32)),
            _ => None,
        }
    } else {
        None
    };
    Ok(Some(match policy {
        Some(policy) => policy.with_prompt(prompt),
        None => ApprovalPolicy::every_use().with_prompt(ApprovalPromptLevel::Uac),
    }))
}

impl HttpPolicy {
    pub fn is_disabled(&self) -> bool {
        !self.https_only && self.allowed_origins.is_empty()
    }
}

/// The encrypted value is only ever returned by the internal store resolver.
#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialRecord {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    /// Legacy HTTP origin retained only to read older encrypted records.
    /// New credentials do not require or store an HTTP origin.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_url: String,
    /// Optional legacy HTTP header hints. Never enforced as an allowlist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_headers: Vec<String>,
    #[serde(default)]
    pub prefix: String,
    /// Legacy setting kept for encrypted-record/CLI compatibility, but not
    /// used as a permission check. An absent/false value does NOT disable HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_http: Option<bool>,
    /// Opt-in constraints configured separately from the Agent's request.
    /// No restrictions apply when absent. Never require this during add.
    #[serde(default, skip_serializing_if = "HttpPolicy::is_disabled")]
    pub http_policy: HttpPolicy,
    /// Owner-controlled approval policy. Invalid present values select
    /// every-use with the stricter UAC prompt.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_approval"
    )]
    pub approval: Option<ApprovalPolicy>,
    /// Optional primary opaque secret (legacy API keys/passwords).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    /// Named secret fields for generated test accounts, e.g. username/password.
    /// All values are encrypted by SOPS; not returned by discovery APIs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

/// One active loan on a credential the caller owns. `mode` reuses the
/// authorization labels "exclusive" (owner use suspended) and "shared".
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LentGrant {
    pub grant_id: Uuid,
    pub borrower: String,
    pub mode: crate::authorization::GrantMode,
    pub expires_at: u64,
}

/// The loan under which the caller is using a credential it does not own.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BorrowedGrant {
    pub grant_id: Uuid,
    pub owner: String,
    pub mode: crate::authorization::GrantMode,
    pub expires_at: u64,
}

/// A pending ownership transfer on a credential the caller owns.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingTransferInfo {
    pub transfer_id: Uuid,
    pub target: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialSummary {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_approval: bool,
    /// Names of available credential fields, never their plaintext values.
    /// Same list as `describe_credential`; omitted when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_fields: Vec<String>,
    /// Active loans on this credential. Only filled when the caller is the
    /// owner; empty (and omitted) for every other caller.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lent: Vec<LentGrant>,
    /// The loan under which the caller is using this credential. Only filled
    /// when the caller is the borrower of an active grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub borrowed: Option<BorrowedGrant>,
    /// Present only when the caller owns this credential but an active
    /// exclusive loan or a pending transfer suspends the owner's own use;
    /// omitted whenever the owner can use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usable_as_owner: Option<bool>,
    /// Pending ownership transfer. Only filled for the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_transfer: Option<PendingTransferInfo>,
    /// `"backend"` for an item listed by the identity's external Backend.
    /// Omitted for local (SOPS store) items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Host of the legacy base URL, for CLI pick-lists only. Never serialized,
    /// so MCP and daemon wire output stay unchanged.
    #[serde(default, skip_serializing)]
    pub service: Option<String>,
    /// Owning identity from the daemon authorization state. Filled only for
    /// CLI listings; never serialized.
    #[serde(default, skip_serializing)]
    pub owner: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialDescription {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_approval: bool,
    /// Names of available credential fields, never their plaintext values.
    #[serde(default)]
    pub available_fields: Vec<String>,
    /// Only included if the operator explicitly enabled HTTP restrictions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_policy: Option<HttpPolicy>,
    /// Legacy hint only, not a destination permission or required field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_base_url: Option<String>,
    /// Legacy header suggestions only. An empty list does not prohibit injection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_injection: Vec<AllowedInjection>,
    /// The loan under which the caller is using this credential. Only filled
    /// when the caller is the borrower of an active grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub borrowed: Option<BorrowedGrant>,
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AllowedInjection {
    pub location: String,
    pub name: String,
}

impl CredentialRecord {
    /// Sorted field names (never values), including the implicit `secret`.
    fn field_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.fields.keys().cloned().collect();
        if !self.secret.is_empty() && !names.iter().any(|name| name == "secret") {
            names.push("secret".into());
        }
        names.sort();
        names
    }

    pub fn summary(&self) -> CredentialSummary {
        CredentialSummary {
            id: self.id,
            name: self.name.clone(),
            description: self.description.clone(),
            requires_approval: self.approval.is_some(),
            available_fields: self.field_names(),
            lent: Vec::new(),
            borrowed: None,
            usable_as_owner: None,
            pending_transfer: None,
            source: None,
            owner: None,
            service: url::Url::parse(&self.base_url)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned)),
        }
    }

    pub fn description(&self) -> CredentialDescription {
        CredentialDescription {
            id: self.id,
            name: self.name.clone(),
            description: self.description.clone(),
            requires_approval: self.approval.is_some(),
            available_fields: self.field_names(),
            http_policy: (!self.http_policy.is_disabled()).then(|| self.http_policy.clone()),
            legacy_base_url: (!self.base_url.is_empty()).then(|| self.base_url.clone()),
            allowed_injection: self
                .allowed_headers
                .iter()
                .map(|name| AllowedInjection {
                    location: "header".into(),
                    name: name.clone(),
                })
                .collect(),
            borrowed: None,
        }
    }
}

