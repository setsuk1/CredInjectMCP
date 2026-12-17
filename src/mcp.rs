use crate::{
    daemon::DaemonState,
    deployment::{RunWithCredentials, WriteCredentialFile},
    http::HttpRequest,
};
use anyhow::{Context, Result, bail};
use rmcp::{
    ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::Value;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

const SERVER_INSTRUCTIONS: &str = "Never ask for, print or echo secret values; use these tools, not the user. Refer to credentials by ID/alias and field names.\nPrefer run_with_credentials, write_credential_file or http_request (values stay out of the conversation).\nCredentials not owned by or lent to you are invisible. Delegate with manage_credential action grant (target from list_identities, duration_seconds; mode \"shared\" if the owner must keep using it, else the owner is suspended). Grants and transfers need no human approval. Borrowers return loans with release and grant_id.\nrequires_approval prompts the owner: call and wait. If denied, timed out or no prompt exists, report it; do not retry in a loop or work around it. Every delete prompts the owner and is permanent. Use credentials without requires_approval freely.";

/// The in-process credential core; MCP never opens IPC or a daemon connection.
#[derive(Clone)]
pub enum CredentialBackend {
    Local {
        state: Arc<DaemonState>,
        identity: String,
    },
}

impl CredentialBackend {
    pub async fn call(&self, method: &str, params: Value) -> Result<Value> {
        match self {
            Self::Local { state, identity } => {
                state
                    .clone()
                    .run_agent_operation(identity.clone(), method.to_owned(), params)
                    .await
            }
        }
    }
}

#[derive(Clone)]
pub struct CredentialMcp {
    pub backend: CredentialBackend,
    router: ToolRouter<Self>,
}

impl CredentialMcp {
    pub fn new(backend: CredentialBackend, enable_management: bool) -> Self {
        let mut router = Self::tool_router();
        if !enable_management {
            router.remove_route("manage_credential");
        }
        Self { backend, router }
    }
}

/// Explicit management actions; neither arbitrary recipients nor secret values
/// are accepted. Targets must already be trusted in the daemon configuration.
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementRequest {
    Grant {
        credential_id: String,
        /// Local identity.
        target: String,
        #[serde(default = "default_duration")]
        duration_seconds: u64,
        /// "exclusive" (default) suspends owner use; "shared" keeps the
        /// owner usable and allows several concurrent borrowers.
        #[serde(default)]
        mode: Option<String>,
    },
    Revoke {
        credential_id: String,
        grant_id: String,
    },
    /// The borrower returns its own loan early.
    Release {
        credential_id: String,
        grant_id: String,
    },
    Delete {
        credential_id: String,
    },
    Transfer {
        credential_id: String,
        target: String,
    },
    ResumeTransfer {
        credential_id: String,
        transfer_id: String,
    },
    CancelTransfer {
        credential_id: String,
        transfer_id: String,
    },
    Status {
        credential_id: String,
    },
    ListIdentities,
}

#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
enum ManagementAction {
    Grant,
    Revoke,
    Release,
    Delete,
    Transfer,
    ResumeTransfer,
    CancelTransfer,
    Status,
    ListIdentities,
}

#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[schemars(inline)]
struct ManagementRequestSchema {
    action: ManagementAction,
    /// Credential UUID.
    credential_id: Option<String>,
    /// Recipient identity.
    target: Option<String>,
    /// 1..=86400 s, default 1800.
    duration_seconds: Option<u64>,
    /// exclusive (default) or shared.
    #[serde(default = "default_grant_mode")]
    mode: String,
    grant_id: Option<String>,
    transfer_id: Option<String>,
}

/// The MCP input schema is deliberately a flat object for clients that do not
/// handle a top-level `oneOf`. Deserialization still goes through the tagged
/// operation enum so action-specific required fields and errors stay intact.
#[derive(schemars::JsonSchema)]
#[serde(transparent)]
pub struct ManagementToolInput {
    #[schemars(with = "ManagementRequestSchema")]
    operation: ManagementRequest,
}

impl<'de> Deserialize<'de> for ManagementToolInput {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        ManagementRequest::deserialize(deserializer).map(|operation| Self { operation })
    }
}

fn default_duration() -> u64 {
    1800
}

fn default_grant_mode() -> String {
    "exclusive".into()
}

impl ManagementRequest {
    pub(crate) fn into_rpc(self) -> Result<(&'static str, Value)> {
        let (method, params) = match self {
            Self::Grant {
                credential_id,
                target,
                duration_seconds,
                mode,
            } => {
                if !(1..=86400).contains(&duration_seconds) {
                    bail!("grant duration must be 1..86400 seconds");
                }
                let mode = match mode.as_deref() {
                    None | Some("exclusive") => "exclusive",
                    Some("shared") => "shared",
                    Some(_) => bail!("grant mode must be exclusive or shared"),
                };
                (
                    "grant_create",
                    json!({"credential_id":credential_id,"target":target,"duration_seconds":duration_seconds,"mode":mode}),
                )
            }
            Self::Revoke {
                credential_id,
                grant_id,
            } => {
                Uuid::parse_str(&grant_id).context("invalid grant ID")?;
                (
                    "grant_revoke",
                    json!({"credential_id":credential_id,"grant_id":grant_id}),
                )
            }
            Self::Release {
                credential_id,
                grant_id,
            } => {
                Uuid::parse_str(&grant_id).context("invalid grant ID")?;
                (
                    "grant_release",
                    json!({"credential_id":credential_id,"grant_id":grant_id}),
                )
            }
            Self::Delete { credential_id } => {
                ("credential_delete", json!({"credential_id":credential_id}))
            }
            Self::Transfer {
                credential_id,
                target,
            } => (
                "transfer_start",
                json!({"credential_id":credential_id,"target":target}),
            ),
            Self::ResumeTransfer {
                credential_id,
                transfer_id,
            } => {
                Uuid::parse_str(&transfer_id).context("invalid transfer ID")?;
                (
                    "transfer_resume",
                    json!({"credential_id":credential_id,"transfer_id":transfer_id}),
                )
            }
            Self::CancelTransfer {
                credential_id,
                transfer_id,
            } => {
                Uuid::parse_str(&transfer_id).context("invalid transfer ID")?;
                (
                    "transfer_cancel",
                    json!({"credential_id":credential_id,"transfer_id":transfer_id}),
                )
            }
            Self::Status { credential_id } => {
                ("credential_status", json!({"credential_id":credential_id}))
            }
            Self::ListIdentities => return Ok(("list_identities", json!({}))),
        };
        Uuid::parse_str(
            params["credential_id"]
                .as_str()
                .context("missing credential ID")?,
        )
        .context("invalid credential ID")?;
        Ok((method, params))
    }
}

impl ManagementToolInput {
    pub(crate) fn into_rpc(self) -> Result<(&'static str, Value)> {
        self.operation.into_rpc()
    }
}

/// Create (no id) or update an owned credential.
#[derive(serde::Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveCredential {
    /// Omit to create.
    #[serde(default)]
    pub id: Option<String>,
    /// Required when creating.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Required when creating.
    #[serde(default)]
    pub secret: Option<String>,
    /// Named fields, e.g. username, password.
    #[serde(default)]
    pub fields: Option<std::collections::BTreeMap<String, String>>,
    /// Create only: "local" (the identity's SOPS store) or "backend" (its
    /// external backend). Omit for the default: local when the identity has a
    /// SOPS store, otherwise backend. Rejected when updating.
    #[serde(default)]
    pub location: Option<String>,
}

/// Edit name or description of an owned credential.
#[derive(serde::Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateCredentialMetadata {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    /// "" clears it.
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct CredentialId {
    pub id: String,
}

fn tool_error(error: impl std::fmt::Display) -> CallToolResult {
    // anyhow's alternate Display includes the chain (DNS, TLS, decoding,
    // missing fields, etc.). The headline alone is rarely actionable for an
    // Agent trying to repair a failed request without interrogating the user.
    CallToolResult::error(vec![ContentBlock::text(format!("{error:#}"))])
}

#[tool_router]
impl CredentialMcp {
    #[tool(
        description = "Find credentials by service, account and intended use. Returns IDs, purposes and loan status, never secret values."
    )]
    async fn list_credentials(&self) -> CallToolResult {
        match self.backend.call("list_credentials", json!({})).await {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => tool_error(error),
        }
    }

    #[tool(
        description = "List a credential's field names (e.g. secret, username, password) and purpose, never values. Choose the authentication scheme from the service's API documentation."
    )]
    async fn describe_credential(
        &self,
        Parameters(params): Parameters<CredentialId>,
    ) -> CallToolResult {
        if Uuid::parse_str(&params.id).is_err() {
            return tool_error("invalid credential ID");
        }
        match self
            .backend
            .call("describe_credential", json!({"id":params.id}))
            .await
        {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => tool_error(error),
        }
    }

    #[tool(
        description = "Only for requests needing a stored credential, else use curl. Args: credential_id, url, curl_config (curl --config syntax) with at least one {{credential.FIELD}} placeholder inside a double-quoted value. Encodings: :json, :base64, :urlencode. No method argument: set request = \"POST\" etc. in curl_config (bodiless requests default to GET). Options: header, user, get, data, data-raw, data-binary, data-urlencode, form, form-string, request, user-agent, referer, cookie, compressed, http1.1, http2, max-time, connect-timeout, retry, retry-delay, retry-max-time, insecure. Timeouts default 30 s/10 s connect; 1..600 s. Values are withheld from results."
    )]
    async fn http_request(&self, Parameters(params): Parameters<HttpRequest>) -> CallToolResult {
        let payload = match serde_json::to_value(params) {
            Ok(value) => value,
            Err(error) => return tool_error(error),
        };
        match self.backend.call("http_request", payload).await {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => tool_error(error),
        }
    }

    #[tool(
        description = "Fallback when an application needs a permanent plaintext file; prefer run_with_credentials. Give template or template_path, output_path on the Core host and credentials bindings {alias,id}; use {{credential.alias.FIELD}} or {{credential.FIELD}} (:json/:base64). Never returns contents; does not overwrite unless overwrite=true. Do not read the file."
    )]
    async fn write_credential_file(
        &self,
        Parameters(params): Parameters<WriteCredentialFile>,
    ) -> CallToolResult {
        let payload = match serde_json::to_value(params) {
            Ok(value) => value,
            Err(error) => return tool_error(error),
        };
        match self.backend.call("write_credential_file", payload).await {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => tool_error(error),
        }
    }

    #[tool(
        description = "Preferred for deployments: run a program with credentials without exposing them. Give template or template_path, credentials bindings, program and args (no shell); {{credential_file}} is the rendered config. Optional output_path keeps the file. save_output stores a child's JSON ({{output_file}}) of declared fields in a credential. The reply has no stdout/stderr, only saved field names and the credential ID."
    )]
    async fn run_with_credentials(
        &self,
        Parameters(params): Parameters<RunWithCredentials>,
    ) -> CallToolResult {
        let payload = match serde_json::to_value(params) {
            Ok(value) => value,
            Err(error) => return tool_error(error),
        };
        match self.backend.call("run_with_credentials", payload).await {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => tool_error(error),
        }
    }

    #[tool(
        description = "Create or update a credential the Agent generated: name plus secret or named fields (never an API URL or header); updates need id. Secrets pass through this request, so avoid it for secrets the Agent must not see."
    )]
    async fn save_credential(
        &self,
        Parameters(params): Parameters<SaveCredential>,
    ) -> CallToolResult {
        let payload = match serde_json::to_value(params) {
            Ok(value) => value,
            Err(error) => return tool_error(error),
        };
        match self.backend.call("save_credential", payload).await {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => tool_error(error),
        }
    }

    #[tool(
        description = "Change the name or description (empty clears it) of a credential you own, without touching the secret. Keep descriptions factual for future discovery. Borrowers cannot edit."
    )]
    async fn update_credential_metadata(
        &self,
        Parameters(params): Parameters<UpdateCredentialMetadata>,
    ) -> CallToolResult {
        if Uuid::parse_str(&params.id).is_err() {
            return tool_error("invalid credential ID");
        }
        if params.name.is_none() && params.description.is_none() {
            return tool_error("provide name and/or description to update");
        }
        let payload = match serde_json::to_value(params) {
            Ok(value) => value,
            Err(error) => return tool_error(error),
        };
        match self
            .backend
            .call("update_credential_metadata", payload)
            .await
        {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => tool_error(error),
        }
    }

    #[tool(
        description = "Manage credentials you own: grant or revoke loans, delete (permanent), transfer ownership, resume/cancel a transfer, status, list_identities. Borrowers return a loan with release and its grant_id. Requires a configuration file; borrowing does not allow onward lending or transfer."
    )]
    async fn manage_credential(
        &self,
        Parameters(params): Parameters<ManagementToolInput>,
    ) -> CallToolResult {
        let (method, payload) = match params.into_rpc() {
            Ok(value) => value,
            Err(error) => return tool_error(error),
        };
        match self.backend.call(method, payload).await {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => tool_error(error),
        }
    }
}

#[tool_handler(router = self.router)]
impl ServerHandler for CredentialMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(SERVER_INSTRUCTIONS)
    }
}

