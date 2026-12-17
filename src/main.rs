mod approval;
#[cfg(windows)]
mod approval_windows;
#[allow(dead_code)]
mod auth_store;
#[allow(dead_code)]
mod authorization;
mod coordination;
mod daemon;
mod deployment;
mod expand;
mod http;
mod mcp;
mod migrate;
mod model;
mod operation_supervisor;
mod process_backend;
mod setup;
mod store;
mod temp_sweep;
mod tools;

use crate::{
    daemon::{DaemonConfig, DaemonState},
    mcp::{CredentialBackend, ManagementRequest},
    model::{ApprovalPolicy, ApprovalPromptLevel, CredentialRecord, CredentialSummary},
    store::{EditOutcome, SopsFileStore},
};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rmcp::{ServiceExt, transport::stdio};
use std::{
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "credinject",
    about = "Self-hosted MCP credential injection with SOPS/age"
)]
struct Cli {
    /// Path to the encrypted credential store.
    #[arg(long, global = true)]
    store: Option<PathBuf>,
    /// Path to the age identity file (not a secret value). Can also use SOPS_AGE_KEY_FILE.
    #[arg(long, global = true)]
    key_file: Option<PathBuf>,
    /// Trusted core configuration; relative paths resolve from this file.
    /// Defaults to ~/.config/credinject/daemon.json when that file exists.
    #[arg(long, global = true, conflicts_with_all = ["store", "key_file"])]
    config: Option<PathBuf>,
    /// Additional PEM CA certificates for upstream HTTPS; verification stays enabled.
    #[arg(long, global = true)]
    ca_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// One-step local setup: create the age key, the shared SOPS store, the state
    /// store and daemon.json (claude, codex, opencode, agy), without overwriting
    /// any existing key, store or configuration. Prints the MCP entries to paste.
    Setup,
    /// Convert per-identity SOPS stores to the shared store and key that setup creates.
    /// --dry-run prints what would change and writes nothing; --apply migrates.
    MigrateStore {
        /// Print counts, owners, conflicts and target paths; write nothing.
        #[arg(long, conflicts_with = "apply", required_unless_present = "apply")]
        dry_run: bool,
        /// Re-encrypt every record to the shared store and replace daemon.json (backup kept).
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        /// Shared store directory to migrate into (default: the setup location).
        #[arg(long)]
        target_store: Option<PathBuf>,
        /// Shared age key file (default: the setup location).
        #[arg(long)]
        target_key_file: Option<PathBuf>,
    },
    /// Create an encrypted local store and register public age recipients.
    Init {
        /// Public age recipients; if omitted, derive ONE recipient from --key-file.
        #[arg(long = "recipient")]
        recipients: Vec<String>,
    },
    /// Create a private age key or display its public age recipient.
    Identity {
        #[command(subcommand)]
        action: IdentityCommand,
    },
    /// Add a credential with values entered through terminal prompts (secrets are hidden).
    Add {
        /// Prompt for metadata, field names and values (secret values always use the hidden prompt).
        #[arg(long)]
        interactive: bool,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        /// Optional account name. Most users can leave this blank when saving
        /// an API token. Encrypted in the Credential's named fields.
        #[arg(long)]
        username: Option<String>,
        /// Legacy optional hint; not used to restrict the request URL.
        #[arg(long, hide = true)]
        base_url: Option<String>,
        /// Legacy optional hint; not used to restrict HTTP header selection.
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Legacy optional default prefix; prefer specifying inject.prefix at request time.
        #[arg(long, default_value = "")]
        prefix: String,
        /// Deprecated no-op accepted for old scripts; both schemes are always supported.
        #[arg(long, hide = true)]
        allow_http: bool,
        /// Optional per-credential public recipients (replaces store defaults).
        #[arg(long = "recipient")]
        recipients: Vec<String>,
    },
    /// List decryptable credentials (metadata only): id, name, service, owner, description.
    /// Undecryptable records are reported on stderr.
    List,
    /// Edit by exact name; omit selection for a numbered list.
    /// Editor: --editor, else `code --wait` if `code` is on PATH, else the OS default.
    /// Never prints plaintext to MCP.
    Edit {
        credential: Option<String>,
        /// Editor command, e.g. "code --wait" or "vim".
        #[arg(long)]
        editor: Option<String>,
    },
    /// Permanently remove a Credential by exact name; omit selection for a numbered list.
    Remove {
        credential: Option<String>,
        /// Skip the terminal name confirmation for scripts.
        #[arg(long)]
        yes: bool,
        /// Identity whose credentials are removed. With daemon.json it must be a
        /// configured identity; omit it to use the only configured identity or
        /// pick one from a numbered list.
        #[arg(long)]
        identity: Option<String>,
    },
    /// Replace {{credential.<ref>.<field>[:<encoding>]}} placeholders in the JSON
    /// value read from stdin and print the expanded JSON on stdout (no daemon).
    /// <ref> is a credential UUID or exact name; a name containing '.' needs its UUID.
    /// Needs --config. Fails closed with nothing on stdout.
    Expand {
        /// Identity whose credentials and grants are used for resolution. With
        /// daemon.json it must be a configured identity; omit it to use the only
        /// configured identity or pick one from a numbered list.
        #[arg(long)]
        identity: Option<String>,
    },
    /// Trusted offline encrypted handoff; does not itself transfer ownership.
    /// verify and receive read the credential from the handoff file; omit the
    /// selection to confirm it from a numbered list.
    Handoff {
        #[command(subcommand)]
        action: HandoffCommand,
    },
    /// Manage temporary, non-transitive HTTP loans (exclusive or shared) as the Owner.
    Grant {
        #[command(subcommand)]
        action: GrantCommand,
    },
    /// Transfer ownership to a trusted local identity.
    Transfer {
        #[command(subcommand)]
        action: TransferCommand,
    },
    /// Inspect a credential's ownership, grants and transfer progress.
    Status {
        /// Exact name; omit to pick from a numbered list.
        credential: Option<String>,
        #[command(flatten)]
        connection: ConnectionArgs,
    },
    /// Serve the default CredInject tools over MCP stdio using the in-process core.
    /// Example MCP entry: command <path>/credinject.exe, args ["serve", "claude"].
    Serve {
        /// This MCP connection's identity. With daemon.json it must be a
        /// configured identity; with one configured identity it may be omitted.
        #[arg(value_name = "IDENTITY", conflicts_with = "identity_flag")]
        identity_arg: Option<String>,
        /// Same as the IDENTITY argument.
        #[arg(long = "identity", value_name = "IDENTITY")]
        identity_flag: Option<String>,
        /// Leave out the agent-facing manage_credential tool (it is on by default).
        #[arg(long)]
        no_management: bool,
        /// Append timestamped, secret-free diagnostics to this file (defaults to <state_store>/audit.log).
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Create a new private age identity at --key-file (never overwrite an existing file).
    Generate,
    /// Show the public age recipient for --key-file (never prints the private key).
    Public,
}

const AGE_KEYGEN_NOT_FOUND: &str = "cannot start age-keygen (looked up next to credinject or on PATH): install age and make sure age-keygen is on PATH";

async fn configured_public_recipient(key_file: Option<&Path>) -> Result<String> {
    let path = key_file.context("set --key-file to your private age identity path")?;
    let output = tokio::process::Command::new(tools::program("age-keygen"))
        .arg("-y")
        .arg(path)
        .output()
        .await
        .context(AGE_KEYGEN_NOT_FOUND)?;
    if !output.status.success() {
        anyhow::bail!("age-keygen could not read the configured private age identity");
    }
    let result = String::from_utf8(output.stdout).context("age-keygen returned invalid UTF-8")?;
    let mut lines = result.lines().filter(|line| !line.trim().is_empty());
    let recipient = lines
        .next()
        .context("the age identity has no public recipient")?;
    if lines.next().is_some() {
        anyhow::bail!(
            "identity file contains multiple keys; pass explicit --recipient values to init"
        );
    }
    Ok(recipient.trim().to_owned())
}

async fn generate_age_identity(key_file: Option<&Path>) -> Result<()> {
    let path = key_file.context("set --key-file to choose the new private identity path")?;
    if std::fs::symlink_metadata(path).is_ok() {
        anyhow::bail!(
            "age identity already exists at {}; refusing to overwrite",
            path.display()
        );
    }
    let parent = path
        .parent()
        .context("identity file has no parent folder")?;
    if !parent.is_dir() {
        std::fs::create_dir_all(parent).context("cannot create identity folder")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let output = tokio::process::Command::new(tools::program("age-keygen"))
        .arg("-o")
        .arg(path)
        .output()
        .await
        .context(AGE_KEYGEN_NOT_FOUND)?;
    if !output.status.success() {
        anyhow::bail!(
            "age-keygen failed; check file permissions and whether the identity already exists"
        );
    }
    println!("Generated private age identity: {}", path.display());
    let recipient = configured_public_recipient(Some(path)).await?;
    println!("Public recipient: {recipient}");
    println!("Keep this private key file outside any Git repository and back it up securely.");
    Ok(())
}

#[derive(clap::Args)]
struct ConnectionArgs {
    /// Identity acting on the credential. With daemon.json it must be a
    /// configured identity; omit it to use the only configured identity or pick
    /// one from a numbered list.
    #[arg(long)]
    identity: Option<String>,
}

#[derive(Subcommand)]
enum HandoffCommand {
    /// Prepare ciphertext for a recipient public key; the source is unchanged.
    Prepare {
        /// Exact name; omit to pick from a numbered list.
        id: Option<String>,
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify recipient decryptability without modifying either Store.
    Verify {
        /// Exact name or UUID of the file's credential; omit to confirm it from a numbered list.
        credential: Option<String>,
        #[arg(long)]
        input: PathBuf,
    },
    /// Verify and import encrypted ciphertext into a different initialized Store.
    Receive {
        /// Exact name or UUID of the file's credential; omit to confirm it from a numbered list.
        credential: Option<String>,
        #[arg(long)]
        input: PathBuf,
    },
}

#[derive(Subcommand)]
enum GrantCommand {
    /// Owner authorizes another configured daemon Identity for bounded HTTP use.
    Issue {
        /// Exact name; omit to pick from a numbered list.
        credential: Option<String>,
        #[arg(long, alias = "target")]
        borrower: String,
        #[arg(long, default_value_t = 1800)]
        duration_seconds: u64,
        /// "exclusive" (default; owner use suspended) or "shared" (owner stays
        /// usable, several concurrent borrowers allowed).
        #[arg(long, default_value = "exclusive")]
        mode: String,
        #[command(flatten)]
        connection: ConnectionArgs,
    },
    /// Owner revokes a previously issued grant. Without arguments, numbered lists
    /// pick the credential and then the grant.
    Revoke {
        /// Exact name or UUID; omit to pick from a numbered list.
        credential: Option<String>,
        /// Grant UUID; omit to pick from that credential's numbered grant list.
        grant_id: Option<String>,
        #[command(flatten)]
        connection: ConnectionArgs,
    },
    /// Borrower returns its own loan early. Without arguments, numbered lists
    /// pick the credential and then the loan.
    Release {
        /// Exact name or UUID; omit to pick from a numbered list.
        credential: Option<String>,
        /// Grant UUID; omit to pick from that credential's numbered loan list.
        grant_id: Option<String>,
        #[command(flatten)]
        connection: ConnectionArgs,
    },
}

#[derive(Subcommand)]
enum TransferCommand {
    /// Verify the recipient, move encrypted material, and commit ownership.
    Start {
        /// Exact name; omit to pick from a numbered list.
        credential: Option<String>,
        /// Configured local identity.
        #[arg(long)]
        target: String,
        #[command(flatten)]
        connection: ConnectionArgs,
    },
    /// Continue a recorded transfer after an outage or interrupted reply.
    /// Without arguments, numbered lists pick the credential and then the transfer.
    Resume {
        /// Exact name or UUID; omit to pick from a numbered list.
        credential: Option<String>,
        /// Transfer UUID; omit to pick from that credential's numbered transfer list.
        transfer_id: Option<String>,
        #[command(flatten)]
        connection: ConnectionArgs,
    },
    /// Cancel a transfer before commit, after the destination confirms discard.
    /// Without arguments, numbered lists pick the credential and then the transfer.
    Cancel {
        /// Exact name or UUID; omit to pick from a numbered list.
        credential: Option<String>,
        /// Transfer UUID; omit to pick from that credential's numbered transfer list.
        transfer_id: Option<String>,
        #[command(flatten)]
        connection: ConnectionArgs,
    },
}

/// Expand a leading ~ in operator-provided paths. VS Code Process tasks do
/// not perform shell tilde expansion; an explicit --store ~/... should work.
fn expand_user_path(path: PathBuf) -> PathBuf {
    if let Some(text) = path.to_str()
        && let Some(tail) = text.strip_prefix("~/").or_else(|| text.strip_prefix("~\\"))
        && let Some(home) = dirs::home_dir()
    {
        return home.join(tail);
    }
    path
}

const PROMPT_NEEDS_TERMINAL: &str = "interactive prompt requires terminal input";

fn prompt_line(label: &str, default: Option<&str>) -> Result<String> {
    prompt_line_with(
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
        label,
        default,
    )
}

fn prompt_line_with<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    label: &str,
    default: Option<&str>,
) -> Result<String> {
    match default {
        Some(value) => write!(writer, "{label} [{value}]: ")?,
        None => write!(writer, "{label}: ")?,
    }
    writer.flush()?;
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        anyhow::bail!("{PROMPT_NEEDS_TERMINAL}");
    }
    let value = line.trim_end_matches(&['\r', '\n'][..]);
    Ok(if value.is_empty() {
        default.unwrap_or("").to_owned()
    } else {
        value.to_owned()
    })
}

#[derive(Debug, PartialEq, Eq)]
struct PromptedField {
    name: String,
    value: String,
    secret: bool,
}

fn validate_prompted_field_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        anyhow::bail!("field names must use only ASCII letters, digits, underscore, or hyphen");
    }
    Ok(())
}

fn prompt_secret_flag<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    default_secret: bool,
) -> Result<bool> {
    let label = if default_secret {
        "Is this value secret? [Y/n]"
    } else {
        "Is this value secret? [y/N]"
    };
    let answer = prompt_line_with(reader, writer, label, None)?;
    match answer.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default_secret),
        "y" | "yes" => Ok(true),
        "n" | "no" => Ok(false),
        _ => anyhow::bail!("answer the secret question with Y or N"),
    }
}

fn prompt_field_with_name<R, W, H>(
    reader: &mut R,
    writer: &mut W,
    hidden_prompt: &mut H,
    name: String,
    default_secret: bool,
    seen: &mut std::collections::BTreeSet<String>,
) -> Result<PromptedField>
where
    R: BufRead,
    W: Write,
    H: FnMut(&str) -> Result<String>,
{
    validate_prompted_field_name(&name)?;
    if !seen.insert(name.clone()) {
        anyhow::bail!("duplicate credential field name '{name}'");
    }
    let secret = prompt_secret_flag(reader, writer, default_secret)?;
    if name == "secret" && !secret {
        anyhow::bail!("the field name 'secret' always uses the primary secret and must be secret");
    }
    let value = if secret {
        hidden_prompt(&format!("{name} (hidden): "))?
    } else {
        prompt_line_with(reader, writer, &name, None)?
    };
    if secret && value.is_empty() {
        anyhow::bail!("secret value for field '{name}' must not be blank");
    }
    Ok(PromptedField {
        name,
        value,
        secret,
    })
}

fn prompt_interactive_fields<R, W, H>(
    reader: &mut R,
    writer: &mut W,
    mut hidden_prompt: H,
    provided_username: Option<String>,
) -> Result<Vec<PromptedField>>
where
    R: BufRead,
    W: Write,
    H: FnMut(&str) -> Result<String>,
{
    writeln!(writer, "Field presets:")?;
    writeln!(writer, "  1) username + password")?;
    writeln!(writer, "  2) API key (single secret)")?;
    writeln!(writer, "  3) key id + secret")?;
    writeln!(writer, "  4) custom fields")?;
    writeln!(
        writer,
        "Preset names are suggestions; enter another name to rename a field."
    )?;
    let preset = prompt_line_with(reader, writer, "Choose preset", Some("1"))?;
    let preset_fields: &[(&str, bool)] = match preset.as_str() {
        "1" => &[],
        "2" => &[("secret", true)],
        "3" => &[("key_id", false), ("secret", true)],
        "4" => &[],
        _ => anyhow::bail!("choose preset 1, 2, 3, or 4"),
    };

    let mut fields = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    if let Some(username) = provided_username.filter(|value| !value.is_empty()) {
        validate_prompted_field_name("username")?;
        seen.insert("username".to_owned());
        fields.push(PromptedField {
            name: "username".to_owned(),
            value: username,
            secret: false,
        });
    }
    if preset == "1" {
        let has_username = if seen.contains("username") {
            true
        } else {
            let name = prompt_line_with(
                reader,
                writer,
                "Username field name (Enter keeps 'username')",
                Some("username"),
            )?;
            let field =
                prompt_field_with_name(reader, writer, &mut hidden_prompt, name, false, &mut seen)?;
            let has_username = field.secret || !field.value.is_empty();
            if has_username {
                fields.push(field);
            } else {
                seen.remove(&field.name);
            }
            has_username
        };
        let suggested_password_name = if has_username { "password" } else { "secret" };
        let name = prompt_line_with(
            reader,
            writer,
            &format!("Field name (Enter keeps '{suggested_password_name}')"),
            Some(suggested_password_name),
        )?;
        fields.push(prompt_field_with_name(
            reader,
            writer,
            &mut hidden_prompt,
            name,
            true,
            &mut seen,
        )?);
    }
    for (suggested_name, default_secret) in preset_fields {
        // Preserve the existing --interactive --username combination while
        // still using the chosen preset for its remaining fields.
        if *suggested_name == "username" && seen.contains("username") {
            continue;
        }
        let name = prompt_line_with(
            reader,
            writer,
            &format!("Field name (Enter keeps '{suggested_name}')"),
            Some(suggested_name),
        )?;
        fields.push(prompt_field_with_name(
            reader,
            writer,
            &mut hidden_prompt,
            name,
            *default_secret,
            &mut seen,
        )?);
    }

    writeln!(
        writer,
        "Add fields one at a time; an empty field name ends the list."
    )?;
    loop {
        let name = prompt_line_with(reader, writer, "Field name", None)?;
        if name.is_empty() {
            break;
        }
        fields.push(prompt_field_with_name(
            reader,
            writer,
            &mut hidden_prompt,
            name,
            true,
            &mut seen,
        )?);
    }
    if !fields.iter().any(|field| field.secret) {
        anyhow::bail!("at least one secret value is required");
    }
    writeln!(writer, "Credential fields (values are not shown):")?;
    for field in &fields {
        writeln!(
            writer,
            "  {} ({})",
            field.name,
            if field.secret { "secret" } else { "non-secret" }
        )?;
    }
    Ok(fields)
}

fn split_prompted_fields(
    fields: Vec<PromptedField>,
) -> Result<(String, std::collections::BTreeMap<String, String>)> {
    if !fields
        .iter()
        .any(|field| field.secret && !field.value.is_empty())
    {
        anyhow::bail!("at least one non-empty secret value is required");
    }
    let mut primary_secret = String::new();
    let mut named_fields = std::collections::BTreeMap::new();
    for field in fields {
        if field.name == "secret" {
            if !field.secret {
                anyhow::bail!(
                    "the field name 'secret' always uses the primary secret and must be secret"
                );
            }
            primary_secret = field.value;
        } else {
            named_fields.insert(field.name, field.value);
        }
    }
    Ok((primary_secret, named_fields))
}

fn required_prompt(label: &str, provided: Option<String>, interactive: bool) -> Result<String> {
    let value = match provided {
        Some(value) if !value.trim().is_empty() => value,
        _ if interactive => prompt_line(label, None)?,
        _ => anyhow::bail!("missing {label}; pass the required CLI argument or use --interactive"),
    };
    if value.trim().is_empty() {
        anyhow::bail!("{label} must not be blank");
    }
    Ok(value)
}

fn parse_interactive_approval(value: &str) -> Result<Option<ApprovalPolicy>> {
    let value = value.trim();
    match value {
        "none" => Ok(None),
        "every_use" => Ok(Some(ApprovalPolicy::every_use())),
        _ => {
            let minutes = value
                .strip_prefix("window:")
                .context("approval mode must be none, every_use, or window:<minutes>")?
                .parse::<u32>()
                .context("approval window minutes must be an integer from 1 to 1440")?;
            if !(1..=1440).contains(&minutes) {
                anyhow::bail!("approval window minutes must be an integer from 1 to 1440");
            }
            Ok(Some(ApprovalPolicy::window(minutes)))
        }
    }
}

fn prompt_interactive_approval_with<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<Option<ApprovalPolicy>> {
    let value = prompt_line_with(
        reader,
        writer,
        "Approval mode (none / every_use / window:<minutes>)",
        Some("none"),
    )?;
    let Some(policy) = parse_interactive_approval(&value)? else {
        return Ok(None);
    };
    let prompt = prompt_line_with(
        reader,
        writer,
        "Approval prompt level (dialog / uac)",
        Some("dialog"),
    )?;
    let prompt = match prompt.trim() {
        "dialog" => ApprovalPromptLevel::Dialog,
        "uac" => ApprovalPromptLevel::Uac,
        _ => anyhow::bail!("approval prompt level must be dialog or uac"),
    };
    Ok(Some(policy.with_prompt(prompt)))
}

fn with_approval_policy(
    mut record: CredentialRecord,
    approval: Option<ApprovalPolicy>,
) -> CredentialRecord {
    record.approval = approval;
    record
}

/// Store-level listing for CLI commands. Records that exist but cannot be
/// decrypted with the selected key are never silently hidden.
async fn list_for_cli(store: &SopsFileStore) -> Result<Vec<CredentialSummary>> {
    let (items, undecryptable) = store.list_checked().await?;
    let key = store.key_description();
    if let Some(notice) = listing_notice(items.len(), undecryptable, &key) {
        eprintln!("{notice}");
    }
    if undecryptable > 0 {
        eprintln!(
            "warning: {undecryptable} credential(s) cannot be decrypted with {key} and are not listed"
        );
    }
    Ok(items)
}

/// Store listing with each owner taken from the daemon's authorization state.
/// Only a daemon.json (not --store/--key-file) has such state; a plain store
/// keeps owner `-`. The item set is unchanged: every decryptable record.
async fn list_with_owners(
    settings: &CoreSettings,
    store: &SopsFileStore,
) -> Result<Vec<CredentialSummary>> {
    let mut items = list_for_cli(store).await?;
    if state_config_path(settings.config.as_deref(), settings.explicit_sops_paths).is_none() {
        return Ok(items);
    }
    let state = settings.state("default").await?;
    let owners = state.cli_owner_map().await?;
    for item in &mut items {
        item.owner = owners.get(&item.id).cloned();
    }
    Ok(items)
}

/// Fails when the store holds credentials but the selected key opens none of them.
/// A store may hold records encrypted for other keys (several identities can share
/// one folder), so this is a notice on stderr, never a silent empty list.
fn listing_notice(listed: usize, undecryptable: usize, key: &str) -> Option<String> {
    if undecryptable == 0 {
        return None;
    }
    if listed == 0 {
        return Some(format!(
            "{undecryptable} credential(s) in this store cannot be opened with the key {key}.              If they are yours, run the command with the key that created them (--key-file)."
        ));
    }
    Some(format!(
        "{undecryptable} more credential(s) in this store belong to another key and are not shown."
    ))
}

/// Resolve a store-level selection (exact name, UUID, or numbered picker) to a credential id.
async fn choose_credential(
    settings: &CoreSettings,
    store: &SopsFileStore,
    selection: Option<&str>,
    verb: &str,
) -> Result<Uuid> {
    let items = list_with_owners(settings, store).await?;
    Ok(choose_credential_from_summaries(&items, selection, verb)?.id)
}

/// Terminal selection shared by every credential command. Name lookup is exact.
/// An ambiguous name, or no argument, opens a numbered list when stdin is a terminal.
fn choose_credential_from_summaries(
    items: &[CredentialSummary],
    selection: Option<&str>,
    verb: &str,
) -> Result<CredentialSummary> {
    pick_credential_with(
        items,
        selection,
        // The list is offered whenever a choice is needed; piped stdin may answer it.
        true,
        verb,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    )
}

fn pick_credential_with<R: BufRead, W: Write>(
    items: &[CredentialSummary],
    selection: Option<&str>,
    interactive: bool,
    verb: &str,
    reader: &mut R,
    writer: &mut W,
) -> Result<CredentialSummary> {
    if items.is_empty() {
        anyhow::bail!(
            "no credentials are available to {verb}; check --store, --key-file or daemon.json"
        );
    }
    match selection {
        Some(selection) => {
            if let Ok(uuid) = Uuid::parse_str(selection) {
                return items
                    .iter()
                    .find(|item| item.id == uuid)
                    .cloned()
                    .context("credential is not accessible from the selected Store/age identity");
            }
            let mut matches: Vec<CredentialSummary> = items
                .iter()
                .filter(|item| item.name == selection)
                .cloned()
                .collect();
            match matches.len() {
                0 => anyhow::bail!(
                    "no Credential has the exact name '{selection}'; run 'credinject list' to see the names"
                ),
                1 => Ok(matches.swap_remove(0)),
                _ if !interactive => anyhow::bail!(
                    "several Credentials are named '{selection}'; run 'credinject {verb}' in a terminal to choose one from a numbered list"
                ),
                _ => pick_from_numbered_list(
                    &matches,
                    "Several Credentials have that name. Choose one",
                    reader,
                    writer,
                ),
            }
        }
        None if !interactive => anyhow::bail!(
            "no Credential was given; give its exact name, or run 'credinject {verb}' in a terminal to choose from a numbered list"
        ),
        None => pick_from_numbered_list(
            items,
            &format!("Select a Credential to {verb}"),
            reader,
            writer,
        ),
    }
}

/// Name, service and owner shown for each credential in the numbered picker.
/// Most records have no URL, so the description stands in for the service.
fn credential_columns(item: &CredentialSummary) -> String {
    let service = match cli_service(item) {
        "-" if !item.description.trim().is_empty() => short(item.description.trim(), 60),
        known => known.to_owned(),
    };
    format!("{}  —  {}  —  {}", item.name, service, cli_owner(item))
}

fn short(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_owned(),
    }
}

/// One `credinject list` line: id, name, service, owner, description (last,
/// so existing readers of the description still find it).
fn cli_list_line(item: &CredentialSummary) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}",
        item.id,
        item.name,
        cli_service(item),
        cli_owner(item),
        item.description
    )
}

/// `-` when the value is unknown: no host in the legacy URL, or no daemon
/// state (plain store) that records owners.
fn cli_service(item: &CredentialSummary) -> &str {
    item.service
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("-")
}

fn cli_owner(item: &CredentialSummary) -> &str {
    item.owner
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("-")
}

fn pick_from_numbered_list<R: BufRead, W: Write>(
    items: &[CredentialSummary],
    heading: &str,
    reader: &mut R,
    writer: &mut W,
) -> Result<CredentialSummary> {
    let labels: Vec<String> = items.iter().map(credential_columns).collect();
    let index = pick_index_from_labels(&labels, heading, "Credential", reader, writer)?;
    Ok(items[index].clone())
}

/// Shows `labels` as a numbered list and returns the zero-based index of the
/// chosen entry. `noun` names the kind of entry in the plain-language errors.
fn pick_index_from_labels<R: BufRead, W: Write>(
    labels: &[String],
    heading: &str,
    noun: &str,
    reader: &mut R,
    writer: &mut W,
) -> Result<usize> {
    writeln!(writer, "{heading}:")?;
    for (index, label) in labels.iter().enumerate() {
        writeln!(writer, "  {}) {}", index + 1, label)?;
    }
    let answer = prompt_line_with(reader, writer, "Number (blank to cancel)", None)?;
    let answer = answer.trim();
    if answer.is_empty() {
        anyhow::bail!("no {noun} selected");
    }
    let index: usize = answer
        .parse()
        .with_context(|| format!("enter the number of a {noun} from the list"))?;
    if index == 0 || index > labels.len() {
        anyhow::bail!("{noun} number is out of range");
    }
    Ok(index - 1)
}

/// A grant or transfer ID for a credential. An ID typed in full is checked for
/// shape and passed on; otherwise the `(id, label)` rows are shown as a numbered
/// list and the chosen row's ID is returned.
fn choose_listed_id<R: BufRead, W: Write>(
    rows: &[(String, String)],
    selection: Option<&str>,
    noun: &str,
    verb: &str,
    reader: &mut R,
    writer: &mut W,
) -> Result<String> {
    if let Some(text) = selection {
        return Uuid::parse_str(text.trim())
            .map(|id| id.to_string())
            .with_context(|| {
                format!(
                    "'{text}' is not a {noun} ID; leave it out to choose the {noun} to {verb} from a numbered list"
                )
            });
    }
    if rows.is_empty() {
        anyhow::bail!("this credential has no {noun} to {verb}");
    }
    let labels: Vec<String> = rows.iter().map(|(_, label)| label.clone()).collect();
    let heading = format!("Choose the {noun} to {verb}");
    let index = pick_index_from_labels(&labels, &heading, noun, reader, writer)?;
    Ok(rows[index].0.clone())
}

/// Plain-language instruction naming every configured identity.
fn identity_choice_error(configured: &[String]) -> String {
    format!(
        "choose an identity with --identity: {}",
        configured.join(", ")
    )
}

/// The identity name for a command. `configured` lists the identities of the
/// trusted configuration, or is None without one: then the explicit name is
/// used as given and omission keeps the legacy "default". With a configuration
/// the explicit name must be configured; omission uses the only configured
/// identity or, when `allow_picker` and several exist, the numbered list.
fn resolve_identity_choice<R: BufRead, W: Write>(
    identity: Option<String>,
    configured: Option<&[String]>,
    allow_picker: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<String> {
    let Some(configured) = configured else {
        return Ok(identity.unwrap_or_else(|| "default".to_owned()));
    };
    if configured.is_empty() {
        anyhow::bail!("daemon must define at least one identity");
    }
    if let Some(name) = identity {
        if configured
            .iter()
            .any(|configured_name| configured_name == &name)
        {
            return Ok(name);
        }
        anyhow::bail!(
            "identity '{name}' is not configured; {}",
            identity_choice_error(configured)
        );
    }
    if configured.len() == 1 {
        return Ok(configured[0].clone());
    }
    if !allow_picker {
        anyhow::bail!("{}", identity_choice_error(configured));
    }
    let labels: Vec<String> = configured.to_vec();
    let index = pick_index_from_labels(&labels, "Choose an identity", "identity", reader, writer)
        .map_err(|error| {
        if error.root_cause().to_string() == PROMPT_NEEDS_TERMINAL {
            anyhow::anyhow!("{}", identity_choice_error(configured))
        } else {
            error
        }
    })?;
    Ok(configured[index].clone())
}

/// A JSON field as plain text: strings without quotes, `-` when absent.
fn json_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "-".to_owned(),
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Loans on a credential from its status reply, not yet revoked: (grant ID, label).
fn grant_rows(status: &serde_json::Value, now: u64) -> Vec<(String, String)> {
    status["grants"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|grant| !grant["revoked"].as_bool().unwrap_or(false))
        .map(|grant| {
            let state = if grant["active"].as_bool().unwrap_or(false) {
                let minutes = grant["expires_at"]
                    .as_u64()
                    .unwrap_or(0)
                    .saturating_sub(now)
                    / 60;
                format!("{minutes} min left")
            } else {
                "ended".to_owned()
            };
            (
                json_text(&grant["id"]),
                format!(
                    "{}  —  {}  —  {}",
                    json_text(&grant["borrower"]),
                    json_text(&grant["mode"]),
                    state
                ),
            )
        })
        .collect()
}

/// Transfers on a credential from its status reply: outgoing first, then incoming.
fn transfer_rows(status: &serde_json::Value) -> Vec<(String, String)> {
    let outgoing = status["outgoing_transfers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|transfer| {
            (
                json_text(&transfer["transfer_id"]),
                format!(
                    "to {}  —  {}",
                    json_text(&transfer["target"]),
                    json_text(&transfer["phase"])
                ),
            )
        });
    let incoming = status["incoming_transfers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|transfer| {
            (
                json_text(&transfer["transfer_id"]),
                format!(
                    "from {}  —  {}",
                    json_text(&transfer["source"]),
                    json_text(&transfer["phase"])
                ),
            )
        });
    outgoing.chain(incoming).collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

fn confirm_remove(yes: bool, name: &str, id: Uuid) -> Result<bool> {
    confirm_remove_with(
        yes,
        name,
        id,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    )
}

fn confirm_remove_with<R: BufRead, W: Write>(
    yes: bool,
    name: &str,
    id: Uuid,
    reader: &mut R,
    writer: &mut W,
) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    writeln!(
        writer,
        "This permanently deletes Credential '{}' ({}).",
        name, id
    )?;
    Ok(prompt_line_with(
        reader,
        writer,
        "Type the exact Credential name to confirm",
        None,
    )? == name)
}

/// The one folder for every default CredInject path: `<home>/.config/credinject`.
/// `setup` writes here, and every command without explicit paths reads here.
pub(crate) fn default_config_dir_in(home: &Path) -> PathBuf {
    home.join(".config").join("credinject")
}

/// Default trusted configuration: `<home>/.config/credinject/daemon.json`.
fn default_config_path_in(home: &Path) -> PathBuf {
    default_config_dir_in(home).join("daemon.json")
}

/// Default SOPS store: `<home>/.config/credinject/store`.
pub(crate) fn default_store_in(home: &Path) -> PathBuf {
    default_config_dir_in(home).join("store")
}

/// Default age key: `<home>/.config/credinject/key.txt`.
pub(crate) fn default_key_file_in(home: &Path) -> PathBuf {
    default_config_dir_in(home).join("key.txt")
}

/// The default age key is used only if no explicit key and no SOPS key
/// environment variable was selected, and only if the file exists.
/// The trusted configuration's top-level `store` and `key_file`; relative paths are
/// resolved against its folder, as the daemon does.
async fn load_config_sops_paths(path: &Path) -> Result<(Option<PathBuf>, Option<PathBuf>)> {
    let data = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("cannot read daemon configuration {}", path.display()))?;
    let mut configuration: DaemonConfig =
        serde_json::from_str(&data).context("invalid daemon JSON configuration")?;
    configuration.resolve_paths(path.parent().unwrap_or_else(|| Path::new(".")))?;
    Ok((configuration.store, configuration.key_file))
}

/// Explicit key first. Otherwise, unless a SOPS key environment variable is set, the
/// configuration's key_file, then the default key if that file exists.
fn resolve_identity_file(
    explicit: Option<PathBuf>,
    config_key: Option<PathBuf>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    explicit.or_else(|| {
        if std::env::var_os("SOPS_AGE_KEY_FILE").is_some()
            || std::env::var_os("SOPS_AGE_KEY").is_some()
        {
            return None;
        }
        config_key.or_else(|| home.map(default_key_file_in).filter(|path| path.is_file()))
    })
}

/// `serve IDENTITY` and `serve --identity IDENTITY` are equivalent; None when
/// neither is given, so the configured identity can be resolved.
fn serve_identity_name(positional: Option<String>, flag: Option<String>) -> Option<String> {
    positional.or(flag)
}

/// An explicit --config wins; otherwise the default file is used if it exists.
fn resolve_config_path(explicit: Option<PathBuf>, home: Option<&Path>) -> Option<PathBuf> {
    explicit.or_else(|| {
        home.map(default_config_path_in)
            .filter(|path| path.is_file())
    })
}

struct CoreSettings {
    store: PathBuf,
    key_file: Option<PathBuf>,
    config: Option<PathBuf>,
    explicit_sops_paths: bool,
    ca_file: Option<PathBuf>,
}

fn state_config_path(config: Option<&Path>, explicit_sops_paths: bool) -> Option<&Path> {
    if explicit_sops_paths { None } else { config }
}

impl CoreSettings {
    async fn state(&self, identity: &str) -> Result<Arc<DaemonState>> {
        if let Some(path) = state_config_path(self.config.as_deref(), self.explicit_sops_paths) {
            let data = tokio::fs::read_to_string(path)
                .await
                .with_context(|| format!("cannot read daemon configuration {}", path.display()))?;
            let mut configuration: DaemonConfig =
                serde_json::from_str(&data).context("invalid daemon JSON configuration")?;
            configuration.resolve_paths(path.parent().unwrap_or_else(|| Path::new(".")))?;
            if let Some(ca_file) = &self.ca_file {
                for identity in configuration.identities.values_mut() {
                    identity.ca_file = Some(ca_file.clone());
                }
            }
            Ok(Arc::new(
                DaemonState::from_config_at(configuration, Some(path.to_path_buf())).await?,
            ))
        } else {
            Ok(Arc::new(DaemonState::from_single_with_ca(
                identity,
                self.store.clone(),
                self.key_file.clone(),
                self.ca_file.as_deref(),
            )?))
        }
    }

    /// The identities of the trusted configuration, sorted; None when no
    /// configuration file is in play (plain store mode).
    async fn configured_identities(&self) -> Result<Option<Vec<String>>> {
        let Some(path) = state_config_path(self.config.as_deref(), self.explicit_sops_paths) else {
            return Ok(None);
        };
        let data = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("cannot read daemon configuration {}", path.display()))?;
        let configuration: DaemonConfig =
            serde_json::from_str(&data).context("invalid daemon JSON configuration")?;
        Ok(Some(configuration.identities.keys().cloned().collect()))
    }

    /// The identity for a command: the explicit name, the only configured
    /// identity, or the numbered list when several are configured.
    async fn resolve_identity(&self, identity: Option<String>) -> Result<String> {
        let configured = self.configured_identities().await?;
        resolve_identity_choice(
            identity,
            configured.as_deref(),
            true,
            &mut io::stdin().lock(),
            &mut io::stdout().lock(),
        )
    }

    /// The identity for `serve`, which owns stdin/stdout for MCP: never a
    /// numbered list, so omission with several identities is an instruction.
    async fn resolve_serve_identity(&self, identity: Option<String>) -> Result<String> {
        let configured = self.configured_identities().await?;
        resolve_identity_choice(
            identity,
            configured.as_deref(),
            false,
            &mut io::stdin().lock(),
            &mut io::stdout().lock(),
        )
    }

    async fn backend(&self, identity: String) -> Result<CredentialBackend> {
        Ok(CredentialBackend::Local {
            state: self.state(&identity).await?,
            identity,
        })
    }

    /// Exact name or UUID, or the numbered picker when no selection is given.
    async fn resolve_credential(
        &self,
        identity: &str,
        selection: Option<&str>,
        verb: &str,
    ) -> Result<String> {
        let state = self.state(identity).await?;
        let items = state.cli_list_credentials(identity).await?;
        Ok(choose_credential_from_summaries(&items, selection, verb)?
            .id
            .to_string())
    }

    async fn manage(&self, identity: String, request: ManagementRequest) -> Result<()> {
        let result = self.management_reply(identity, request).await?;
        println!("{}", serde_json::to_string_pretty(&result)?);
        Ok(())
    }

    /// The management reply without printing it, for pickers that need the status.
    async fn management_reply(
        &self,
        identity: String,
        request: ManagementRequest,
    ) -> Result<serde_json::Value> {
        let (method, params) = request.into_rpc()?;
        self.backend(identity).await?.call(method, params).await
    }

    /// Status of one credential, read for a numbered grant or transfer list.
    async fn status_reply(&self, identity: &str, credential_id: &str) -> Result<serde_json::Value> {
        self.management_reply(
            identity.to_owned(),
            ManagementRequest::Status {
                credential_id: credential_id.to_owned(),
            },
        )
        .await
    }
}

/// Grant ID for revoke or release. The status is read only when the operator
/// did not type an ID, so a typed ID needs no extra call.
async fn choose_grant_id(
    settings: &CoreSettings,
    identity: &str,
    credential_id: &str,
    selection: Option<&str>,
    verb: &str,
) -> Result<String> {
    let rows = if selection.is_some() {
        Vec::new()
    } else {
        grant_rows(
            &settings.status_reply(identity, credential_id).await?,
            unix_now(),
        )
    };
    choose_listed_id(
        &rows,
        selection,
        "grant",
        verb,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    )
}

/// Transfer ID for resume or cancel; same rule as `choose_grant_id`.
async fn choose_transfer_id(
    settings: &CoreSettings,
    identity: &str,
    credential_id: &str,
    selection: Option<&str>,
    verb: &str,
) -> Result<String> {
    let rows = if selection.is_some() {
        Vec::new()
    } else {
        transfer_rows(&settings.status_reply(identity, credential_id).await?)
    };
    choose_listed_id(
        &rows,
        selection,
        "transfer",
        verb,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    )
}

/// The credential inside a handoff file. The file holds exactly one, so the
/// numbered list has one entry that the operator confirms with its number.
async fn choose_handoff_credential(
    store: &SopsFileStore,
    bundle: &Path,
    selection: Option<&str>,
    verb: &str,
) -> Result<Uuid> {
    let record = store.handoff_record(bundle).await?;
    if let Some(text) = selection {
        // The local Store does not hold this credential yet, so the picker's
        // "not in this Store" wording would mislead; say what the file holds.
        let matches = match Uuid::parse_str(text.trim()) {
            Ok(id) => id == record.id,
            Err(_) => text == record.name,
        };
        if !matches {
            anyhow::bail!(
                "this handoff file holds a different credential; leave out the credential to confirm the one in the file"
            );
        }
    }
    Ok(choose_credential_from_summaries(&[record.summary()], selection, verb)?.id)
}

fn main() -> Result<()> {
    // The elevated approval helper must ignore the environment and the global
    // CLI options, so it is dispatched before clap (and its env fallbacks) run.
    #[cfg(windows)]
    if let Some(code) = approval_windows::helper_entry(std::env::args_os()) {
        std::process::exit(code);
    }
    let args = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start async runtime")?;
    let result = runtime.block_on(run(args));
    // The core has already drained owned operations before run returns.
    // Tokio's stdin adapter may still have an uninterruptible blocking read
    // while the MCP host keeps its pipe open. A bounded runtime shutdown lets
    // normal application destructors run without waiting forever for that fd.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

async fn run(args: Cli) -> Result<()> {
    if matches!(args.command, Command::Setup) {
        return setup::run_cli(args.store, args.key_file, args.config).await;
    }
    if let Command::MigrateStore {
        dry_run,
        apply,
        target_store,
        target_key_file,
    } = args.command
    {
        let mode = if apply {
            migrate::Mode::Apply
        } else {
            debug_assert!(dry_run, "clap requires --dry-run or --apply");
            migrate::Mode::DryRun
        };
        if args.store.is_some() || args.key_file.is_some() {
            anyhow::bail!("migrate-store uses --target-store and --target-key-file");
        }
        return migrate::run_cli(args.config, target_store, target_key_file, mode).await;
    }
    let explicit_sops_path = args.store.is_some() || args.key_file.is_some();
    let home = dirs::home_dir();
    let config = resolve_config_path(args.config, home.as_deref());
    // Without --store/--key-file, store-level commands use the top-level store and
    // key_file of the trusted configuration, exactly as the daemon does.
    let (config_store, config_key) = match &config {
        Some(path) if !explicit_sops_path => load_config_sops_paths(path).await?,
        _ => (None, None),
    };
    let store = match args.store {
        Some(store) => expand_user_path(store),
        None => match config_store {
            Some(store) => store,
            None => default_store_in(
                home.as_deref()
                    .context("cannot find the home folder for the default store")?,
            ),
        },
    };
    let settings = CoreSettings {
        store,
        key_file: resolve_identity_file(
            args.key_file.map(expand_user_path),
            config_key,
            // With a configuration file, its key_file is the only source (no default key.txt).
            if config.is_some() && !explicit_sops_path {
                None
            } else {
                home.as_deref()
            },
        ),
        config,
        explicit_sops_paths: explicit_sops_path,
        ca_file: args.ca_file,
    };
    let store = SopsFileStore::new(settings.store.clone(), settings.key_file.clone());
    match args.command {
        Command::Setup => unreachable!("setup returns before the store is opened"),
        Command::MigrateStore { .. } => {
            unreachable!("migrate-store returns before the store is opened")
        }
        Command::Init { mut recipients } => {
            if recipients.is_empty() {
                recipients.push(configured_public_recipient(settings.key_file.as_deref()).await?);
            }
            store.initialize(&recipients).await?;
            println!("Initialized encrypted store at {}", store.root().display());
            println!(
                "New credentials will be encrypted to {} recipient(s) by default.",
                recipients.len()
            );
        }
        Command::Identity { action } => match action {
            IdentityCommand::Generate => {
                generate_age_identity(settings.key_file.as_deref()).await?;
            }
            IdentityCommand::Public => {
                println!(
                    "{}",
                    configured_public_recipient(settings.key_file.as_deref()).await?
                );
            }
        },
        Command::Add {
            interactive,
            name,
            description,
            username,
            base_url,
            headers,
            prefix,
            allow_http,
            recipients,
        } => {
            if interactive {
                println!("Adding Credential to {}", store.root().display());
                println!(
                    "Enter field names and choose which values are secret; secret values use a hidden terminal prompt."
                );
            }
            let name = required_prompt("--name / Credential name", name, interactive)?;
            let description = if interactive {
                match description {
                    Some(value) => value,
                    None => prompt_line("Description (optional)", Some(""))?,
                }
            } else {
                description.unwrap_or_default()
            };
            let approval = if interactive {
                prompt_interactive_approval_with(&mut io::stdin().lock(), &mut io::stdout().lock())?
            } else {
                None
            };
            let base_url = base_url.unwrap_or_default();
            let (secret, fields) = if interactive {
                let prompted_fields = prompt_interactive_fields(
                    &mut io::stdin().lock(),
                    &mut io::stdout().lock(),
                    |label| {
                        rpassword::prompt_password(label)
                            .context("cannot read secret from terminal")
                    },
                    username,
                )?;
                split_prompted_fields(prompted_fields)?
            } else {
                let username = username.unwrap_or_default();
                let mut fields = std::collections::BTreeMap::new();
                let has_username = !username.is_empty();
                if has_username {
                    fields.insert("username".to_owned(), username);
                }
                // Never accept the raw secret in process arguments or MCP tool calls.
                let prompt = if has_username {
                    "Password (hidden): "
                } else {
                    "API Key (hidden): "
                };
                let secret = rpassword::prompt_password(prompt)
                    .context("cannot read secret from terminal")?;
                // Preserve the existing non-interactive username/password mapping.
                let secret = if has_username {
                    fields.insert("password".to_owned(), secret);
                    String::new()
                } else {
                    secret
                };
                (secret, fields)
            };
            let record = with_approval_policy(
                CredentialRecord {
                    id: Uuid::new_v4(),
                    name,
                    description,
                    base_url,
                    allowed_headers: headers,
                    prefix,
                    // Preserve explicit legacy CLI usage without making HTTP opt-in.
                    allow_http: allow_http.then_some(true),
                    http_policy: Default::default(),
                    approval: None,
                    secret,
                    fields,
                },
                approval,
            );
            store.add(&record, &recipients).await?;
            println!(
                "Added '{}' ({}) in {}",
                record.name,
                record.id,
                store.root().display()
            );
        }
        Command::List => {
            for item in list_with_owners(&settings, &store).await? {
                println!("{}", cli_list_line(&item));
            }
        }
        Command::Edit { credential, editor } => {
            let id = choose_credential(&settings, &store, credential.as_deref(), "edit").await?;
            let editor = tools::select_editor(editor.as_deref(), tools::on_path("code"));
            println!("Editing {id} with '{editor}'; save AND close the editor tab to finish.");
            match store.edit(id, &editor).await? {
                EditOutcome::Updated => {
                    println!("Updated {id} in {}", store.root().display());
                }
                EditOutcome::Unchanged => {
                    println!(
                        "No changes were saved in the editor; credential unchanged. Save the file (Ctrl+S) before closing the tab."
                    );
                }
            }
        }
        Command::Remove {
            credential,
            yes,
            identity,
        } => {
            let identity = settings.resolve_identity(identity).await?;
            let state = settings.state(&identity).await?;
            if let Some(log_path) = state.default_audit_log_path() {
                state.set_diagnostics(Arc::new(daemon::DiagnosticLog::open(Some(&log_path))?));
            }
            let items = state.cli_list_credentials(&identity).await?;
            let selected =
                choose_credential_from_summaries(&items, credential.as_deref(), "remove")?;
            println!(
                "Permanently deleting Credential '{}' ({}).",
                selected.name, selected.id
            );
            if !confirm_remove(yes, &selected.name, selected.id)? {
                println!("Deletion cancelled; the Credential was left unchanged.");
                return Ok(());
            }
            state
                .remove_credential_from_cli(&identity, selected.id)
                .await?;
            println!("Deleted '{}' ({})", selected.name, selected.id);
        }
        Command::Expand { identity } => {
            if state_config_path(settings.config.as_deref(), settings.explicit_sops_paths).is_none()
            {
                anyhow::bail!("expand requires --config");
            }
            let input = expand::read_expand_input(io::stdin().lock())?;
            // Resolve after the JSON document is read so the identity picker can
            // never consume the document from stdin.
            let identity = settings.resolve_identity(identity).await?;
            let state = settings.state(&identity).await?;
            if let Some(log_path) = state.default_audit_log_path() {
                state.set_diagnostics(Arc::new(daemon::DiagnosticLog::open(Some(&log_path))?));
            }
            let result = expand::expand_document(state.clone(), &identity, &input).await;
            state.shutdown_operations().await;
            // Only the fixed top-level text is shown; no cause chain can carry a value.
            let expanded = result.map_err(|error| anyhow::anyhow!("{error}"))?;
            println!("{expanded}");
        }
        Command::Handoff { action } => match action {
            HandoffCommand::Prepare {
                id,
                recipient,
                output,
            } => {
                let id =
                    choose_credential(&settings, &store, id.as_deref(), "handoff prepare").await?;
                store.prepare_handoff(id, &recipient, &output).await?;
                println!(
                    "Prepared encrypted handoff for {id} at {}",
                    output.display()
                );
                println!("Source ownership and ciphertext remain unchanged.");
            }
            HandoffCommand::Verify { credential, input } => {
                let id = choose_handoff_credential(
                    &store,
                    &input,
                    credential.as_deref(),
                    "handoff verify",
                )
                .await?;
                store.verify_handoff(id, &input).await?;
                println!("Verified encrypted handoff for {id} with configured identity.");
                println!("No Credential was imported or ownership transferred.");
            }
            HandoffCommand::Receive { credential, input } => {
                let id = choose_handoff_credential(
                    &store,
                    &input,
                    credential.as_deref(),
                    "handoff receive",
                )
                .await?;
                store.receive_handoff(id, &input).await?;
                println!("Imported encrypted handoff for {id} into receiving Store.");
                println!("This is not an owner/ACL transfer or upstream credential revocation.");
            }
        },
        Command::Grant { action } => match action {
            GrantCommand::Issue {
                credential,
                borrower,
                duration_seconds,
                mode,
                connection,
            } => {
                let identity = settings.resolve_identity(connection.identity).await?;
                let credential_id = settings
                    .resolve_credential(&identity, credential.as_deref(), "grant issue")
                    .await?;
                settings
                    .manage(
                        identity,
                        ManagementRequest::Grant {
                            credential_id,
                            target: borrower,
                            duration_seconds,
                            mode: Some(mode),
                        },
                    )
                    .await?;
            }
            GrantCommand::Revoke {
                credential,
                grant_id,
                connection,
            } => {
                let identity = settings.resolve_identity(connection.identity).await?;
                let credential_id = settings
                    .resolve_credential(&identity, credential.as_deref(), "grant revoke")
                    .await?;
                let grant_id = choose_grant_id(
                    &settings,
                    &identity,
                    &credential_id,
                    grant_id.as_deref(),
                    "revoke",
                )
                .await?;
                settings
                    .manage(
                        identity,
                        ManagementRequest::Revoke {
                            credential_id,
                            grant_id,
                        },
                    )
                    .await?;
            }
            GrantCommand::Release {
                credential,
                grant_id,
                connection,
            } => {
                let identity = settings.resolve_identity(connection.identity).await?;
                let credential_id = settings
                    .resolve_credential(&identity, credential.as_deref(), "grant release")
                    .await?;
                let grant_id = choose_grant_id(
                    &settings,
                    &identity,
                    &credential_id,
                    grant_id.as_deref(),
                    "release",
                )
                .await?;
                settings
                    .manage(
                        identity,
                        ManagementRequest::Release {
                            credential_id,
                            grant_id,
                        },
                    )
                    .await?;
            }
        },
        Command::Transfer { action } => match action {
            TransferCommand::Start {
                credential,
                target,
                connection,
            } => {
                let identity = settings.resolve_identity(connection.identity).await?;
                let credential_id = settings
                    .resolve_credential(&identity, credential.as_deref(), "transfer start")
                    .await?;
                settings
                    .manage(
                        identity,
                        ManagementRequest::Transfer {
                            credential_id,
                            target,
                        },
                    )
                    .await?;
            }
            TransferCommand::Resume {
                credential,
                transfer_id,
                connection,
            } => {
                let identity = settings.resolve_identity(connection.identity).await?;
                let credential_id = settings
                    .resolve_credential(&identity, credential.as_deref(), "transfer resume")
                    .await?;
                let transfer_id = choose_transfer_id(
                    &settings,
                    &identity,
                    &credential_id,
                    transfer_id.as_deref(),
                    "resume",
                )
                .await?;
                settings
                    .manage(
                        identity,
                        ManagementRequest::ResumeTransfer {
                            credential_id,
                            transfer_id,
                        },
                    )
                    .await?;
            }
            TransferCommand::Cancel {
                credential,
                transfer_id,
                connection,
            } => {
                let identity = settings.resolve_identity(connection.identity).await?;
                let credential_id = settings
                    .resolve_credential(&identity, credential.as_deref(), "transfer cancel")
                    .await?;
                let transfer_id = choose_transfer_id(
                    &settings,
                    &identity,
                    &credential_id,
                    transfer_id.as_deref(),
                    "cancel",
                )
                .await?;
                settings
                    .manage(
                        identity,
                        ManagementRequest::CancelTransfer {
                            credential_id,
                            transfer_id,
                        },
                    )
                    .await?;
            }
        },
        Command::Status {
            credential,
            connection,
        } => {
            let identity = settings.resolve_identity(connection.identity).await?;
            let credential_id = settings
                .resolve_credential(&identity, credential.as_deref(), "status")
                .await?;
            settings
                .manage(identity, ManagementRequest::Status { credential_id })
                .await?;
        }
        Command::Serve {
            identity_arg,
            identity_flag,
            no_management,
            log_file,
        } => {
            let identity = settings
                .resolve_serve_identity(serve_identity_name(identity_arg, identity_flag))
                .await?;
            temp_sweep::sweep_system_temp_dir();
            // MCP runs the credential core and HTTP executor in this process.
            let state = settings.state(&identity).await?;
            let default_log = state.default_audit_log_path();
            let effective_log = log_file.as_deref().or(default_log.as_deref());
            if effective_log.is_some() {
                state.set_diagnostics(Arc::new(daemon::DiagnosticLog::open(effective_log)?));
            }
            let backend = CredentialBackend::Local {
                state: state.clone(),
                identity,
            };
            let server = mcp::CredentialMcp::new(backend, !no_management)
                .serve(stdio())
                .await?;
            let result: Result<()> = tokio::select! {
                result = server.waiting() => result.map(|_| ()).map_err(Into::into),
                result = daemon::shutdown_signal() => result,
            };
            state.shutdown_operations().await;
            result?;
        }
    }
    Ok(())
}




