//! `credinject migrate-store`: moves per-identity SOPS stores into the shared
//! store and age key that `credinject setup` creates.
//!
//! Dry-run only reads. Apply re-encrypts every record to the shared recipient,
//! verifies each new file before counting it, registers owners in durable
//! state, and then replaces daemon.json (the previous file is kept as a
//! backup). Old stores are only read, never written.

use crate::{
    auth_store::{CoordinationStore, SopsCoordinationStore},
    configured_public_recipient,
    coordination::{CoordinationState, TransferPhase},
    daemon::{DaemonConfig, has_sops_source},
    model::CredentialRecord,
    setup::{self, ConfigLayout},
    store::{CredentialStore, SopsFileStore},
};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// Fields that describe a per-identity store. They are removed from every
/// SOPS identity when it moves to the shared store.
const PER_IDENTITY_FIELDS: [&str; 3] = ["store", "key_file", "recipient"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    DryRun,
    Apply,
}

pub(crate) struct MigrateOptions {
    /// Source daemon.json. `--apply` replaces this file after keeping a backup.
    pub config: PathBuf,
    /// Target shared store directory (absolute).
    pub store: PathBuf,
    /// Target shared age key (absolute).
    pub key_file: PathBuf,
}

/// Entry point for `credinject migrate-store [--config <file>] (--dry-run | --apply)
/// [--store <dir>] [--key-file <file>]`.
pub(crate) async fn run_cli(
    config: Option<PathBuf>,
    store: Option<PathBuf>,
    key_file: Option<PathBuf>,
    mode: Mode,
) -> Result<()> {
    let home =
        dirs::home_dir().context("cannot find the home folder for the default configuration")?;
    let config = crate::resolve_config_path(config, Some(home.as_path()))
        .context("no daemon.json found; run `credinject setup` first or pass --config")?;
    let options = MigrateOptions {
        config,
        store: setup::absolute(
            store
                .map(crate::expand_user_path)
                .unwrap_or_else(|| crate::default_store_in(&home)),
        )?,
        key_file: setup::absolute(
            key_file
                .map(crate::expand_user_path)
                .unwrap_or_else(|| crate::default_key_file_in(&home)),
        )?,
    };
    run_migration(&options, mode, &mut std::io::stdout()).await
}

pub(crate) async fn run_migration<W: Write>(
    options: &MigrateOptions,
    mode: Mode,
    out: &mut W,
) -> Result<()> {
    let text = fs::read_to_string(&options.config).with_context(|| {
        format!(
            "cannot read daemon configuration {}",
            options.config.display()
        )
    })?;
    let raw: Value = serde_json::from_str(&text)
        .context("daemon.json is not valid JSON; nothing was changed")?;
    if setup::config_layout(&raw) == ConfigLayout::Shared {
        bail!(
            "{} is already in shared mode; nothing to migrate",
            options.config.display()
        );
    }
    let mut config: DaemonConfig =
        serde_json::from_value(raw.clone()).context("invalid daemon JSON configuration")?;
    config.resolve_paths(options.config.parent().unwrap_or_else(|| Path::new(".")))?;
    let state_config = config
        .state_store
        .as_ref()
        .context("migrate-store needs state_store in daemon.json: owners are recorded there")?;
    let state_key = state_config
        .key_file
        .clone()
        .context("state_store requires an explicit key_file")?;
    let state_store = SopsCoordinationStore::new(
        config.daemon_id.clone(),
        SopsFileStore::new(state_config.store.clone(), Some(state_key)),
    );
    let state = state_store.load().await?;
    let target = SopsFileStore::new(options.store.clone(), Some(options.key_file.clone()));
    let plan = build_plan(&config, &state, &target, &options.key_file).await?;
    print_plan(&plan, options, out)?;
    if !plan.conflicts.is_empty() || plan.pending > 0 {
        bail!(
            "migration refused: {} conflict(s), {} pending transfer(s); nothing was changed",
            plan.conflicts.len(),
            plan.pending
        );
    }
    if mode == Mode::DryRun {
        writeln!(
            out,
            "Dry run: nothing was written. Run with --apply to migrate."
        )?;
        return Ok(());
    }
    apply(options, &raw, &state_store, &plan, out).await
}

#[derive(Default)]
struct Plan {
    /// Revision of the durable state when it was read; checked again before the switch.
    revision: u64,
    /// SOPS identities with the number of record files in their store.
    identities: Vec<(String, usize)>,
    /// Distinct credential IDs found in the source stores.
    unique: usize,
    /// Records to re-encrypt into the shared store.
    records: BTreeMap<Uuid, CredentialRecord>,
    /// Records the shared store already holds with the same plaintext.
    already_present: BTreeSet<Uuid>,
    /// Owners to register in durable state (not registered yet).
    owners: Vec<(Uuid, String)>,
    conflicts: Vec<String>,
    /// Transfers in progress; the migration refuses to run while any exist.
    pending: usize,
}

/// One copy of a credential read from a source store.
struct Found {
    value: Value,
    record: CredentialRecord,
    /// Canonical key file that decrypted this copy.
    key: PathBuf,
}

async fn build_plan(
    config: &DaemonConfig,
    state: &CoordinationState,
    target: &SopsFileStore,
    target_key: &Path,
) -> Result<Plan> {
    let mut plan = Plan {
        revision: state.revision,
        pending: pending_transfers(state),
        ..Plan::default()
    };

    // Effective store and key of every SOPS identity: its own fields, else the top-level ones.
    // A combined identity (store + backend) contributes its SOPS part only.
    let mut members: Vec<(String, PathBuf, PathBuf)> = Vec::new();
    for (name, item) in &config.identities {
        let has_sops = has_sops_source(
            !item.store.as_os_str().is_empty(),
            item.backend.is_some(),
            config.store.is_some(),
        );
        if item.backend.is_some() && !has_sops {
            continue;
        }
        let store = if item.store.as_os_str().is_empty() {
            config.store.clone().unwrap_or_default()
        } else {
            item.store.clone()
        };
        let key = item.key_file.clone().or_else(|| config.key_file.clone());
        let Some(key) = key.filter(|_| !store.as_os_str().is_empty()) else {
            bail!(
                "SOPS identity {name} needs a store and a key_file (its own or the top-level ones)"
            );
        };
        members.push((name.clone(), store, key));
    }

    // Identities that share a key can decrypt each other's records.
    let mut key_members: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    for (name, _, key) in &members {
        key_members
            .entry(canonical_path(key))
            .or_default()
            .push(name.clone());
    }

    // Read every store once, with its own key. A store shared by several
    // identities is read once; each identity still reports its file count.
    let mut found: BTreeMap<Uuid, Vec<Found>> = BTreeMap::new();
    let mut seen: BTreeSet<(PathBuf, PathBuf)> = BTreeSet::new();
    for (name, store, key) in &members {
        let ids = record_ids(store)?;
        plan.identities.push((name.clone(), ids.len()));
        if !seen.insert((canonical_path(store), canonical_path(key))) {
            continue;
        }
        let reader = SopsFileStore::new(store.clone(), Some(key.clone()));
        for id in ids {
            match reader.resolve(id).await {
                Ok(record) => {
                    let value = serde_json::to_value(&record)?;
                    found.entry(id).or_default().push(Found {
                        value,
                        record,
                        key: canonical_path(key),
                    });
                }
                Err(_) => plan.conflicts.push(format!(
                    "{id}: cannot be decrypted with the key of its store"
                )),
            }
        }
    }
    plan.unique = found.len();

    let target_key_exists = fs::symlink_metadata(target_key).is_ok();
    if fs::symlink_metadata(target.root().join(".recipients")).is_ok() {
        if target_key_exists {
            let recipient = configured_public_recipient(Some(target_key)).await?;
            if !target.recipients().await?.contains(&recipient) {
                plan.conflicts
                    .push("target store belongs to another age recipient".to_owned());
            }
        } else {
            plan.conflicts
                .push("target store exists but its key file is missing".to_owned());
        }
    }

    for (id, sources) in found {
        let first = &sources[0];
        if sources.iter().any(|source| source.value != first.value) {
            plan.conflicts
                .push(format!("{id}: different plaintext in several stores"));
            continue;
        }
        let (owner, register) = match decide_owner(id, config, state, &key_members, &sources) {
            Ok(decision) => decision,
            Err(conflict) => {
                plan.conflicts.push(conflict);
                continue;
            }
        };
        if register {
            plan.owners.push((id, owner));
        }
        // An interrupted earlier run may already have written this record.
        let present = if fs::symlink_metadata(target.path_for(id)).is_ok() {
            let existing = target.resolve(id).await.ok();
            let same = existing.and_then(|record| serde_json::to_value(record).ok());
            if same.as_ref() != Some(&first.value) {
                plan.conflicts.push(format!(
                    "{id}: the target store already holds a record that does not match"
                ));
                continue;
            }
            true
        } else {
            false
        };
        if present {
            plan.already_present.insert(id);
        } else {
            plan.records.insert(id, first.record.clone());
        }
    }
    Ok(plan)
}

/// Owner of one record. Durable state wins, then the `owners` bootstrap map,
/// then the only identity that can decrypt the record. Returns whether the
/// owner still has to be registered in state.
fn decide_owner(
    id: Uuid,
    config: &DaemonConfig,
    state: &CoordinationState,
    key_members: &BTreeMap<PathBuf, Vec<String>>,
    sources: &[Found],
) -> std::result::Result<(String, bool), String> {
    if let Some(entry) = state.authorization.entries.get(&id) {
        return Ok((entry.owner.clone(), false));
    }
    if let Some(owner) = config.owners.get(&id) {
        if config.identities.contains_key(owner) {
            return Ok((owner.clone(), true));
        }
        return Err(format!(
            "{id}: owners names an identity that is not configured"
        ));
    }
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    for source in sources {
        if let Some(names) = key_members.get(&source.key) {
            candidates.extend(names.iter().cloned());
        }
    }
    if let (1, Some(owner)) = (candidates.len(), candidates.iter().next()) {
        return Ok((owner.clone(), true));
    }
    Err(format!(
        "{id}: no single identity can decrypt it and no owner is recorded"
    ))
}

fn print_plan<W: Write>(plan: &Plan, options: &MigrateOptions, out: &mut W) -> Result<()> {
    writeln!(out, "identities={}", plan.identities.len())?;
    for (name, count) in &plan.identities {
        writeln!(out, "  {name}: records={count}")?;
    }
    writeln!(
        out,
        "records={}, conflicts={}, owners_to_register={}, pending_transfers={}, would_reencrypt={}, already_in_target={}",
        plan.unique,
        plan.conflicts.len(),
        plan.owners.len(),
        plan.pending,
        plan.records.len(),
        plan.already_present.len()
    )?;
    for conflict in &plan.conflicts {
        writeln!(out, "conflict: {conflict}")?;
    }
    writeln!(out, "target store: {}", options.store.display())?;
    writeln!(out, "target key: {}", options.key_file.display())?;
    writeln!(out, "target config: {}", options.config.display())?;
    Ok(())
}

async fn apply<W: Write>(
    options: &MigrateOptions,
    raw: &Value,
    state_store: &SopsCoordinationStore,
    plan: &Plan,
    out: &mut W,
) -> Result<()> {
    // Check the new configuration before anything is written.
    let new_text = shared_config_text(raw, &options.store, &options.key_file)?;
    let new_value: Value = serde_json::from_str(&new_text)?;
    if setup::config_layout(&new_value) != ConfigLayout::Shared {
        bail!("internal error: the new daemon.json is not in shared mode; nothing was changed");
    }
    serde_json::from_str::<DaemonConfig>(&new_text)
        .context("the new daemon.json would not load; nothing was changed")?;

    let recipient =
        setup::prepare_encrypted_roots(&options.key_file, &[options.store.as_path()], out).await?;
    let target = SopsFileStore::new(options.store.clone(), Some(options.key_file.clone()));
    for (id, record) in &plan.records {
        let expected = serde_json::to_value(record)?;
        let encrypted = target
            .encrypt_record_for_recipient(record, &recipient)
            .await?;
        let in_memory = target.validate_bundle(*id, &encrypted).await?;
        if serde_json::to_value(&in_memory)? != expected {
            bail!(
                "a re-encrypted record does not match its source; migration stopped, daemon.json unchanged"
            );
        }
        target.import_bundle(*id, &encrypted).await?;
        let written = target.resolve(*id).await?;
        if serde_json::to_value(&written)? != expected {
            bail!(
                "a written record does not match its source; migration stopped, daemon.json unchanged"
            );
        }
    }

    // Owners go into durable state under the state lock. The revision check
    // stops the switch if the state changed since the plan was made.
    let planned_revision = plan.revision;
    let owners = plan.owners.clone();
    state_store
        .update(|current| {
            if current.revision != planned_revision {
                bail!("durable state changed during migration; nothing was switched, run migrate-store again");
            }
            if pending_transfers(current) > 0 {
                bail!("a transfer started during migration; nothing was switched");
            }
            for (id, owner) in &owners {
                if !current.authorization.entries.contains_key(id) {
                    current.authorization.register(*id, owner)?;
                }
            }
            Ok(())
        })
        .await
        .context("cannot record owners in durable state; daemon.json unchanged")?;

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before 1970")?
        .as_secs();
    let file_name = options
        .config
        .file_name()
        .and_then(|name| name.to_str())
        .context("daemon.json path has no usable file name")?
        .to_owned();
    let backup = options
        .config
        .with_file_name(format!("{file_name}.bak-{stamp}"));
    let original = fs::read(&options.config)
        .with_context(|| format!("cannot read {}", options.config.display()))?;
    let mut backup_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&backup)
        .with_context(|| format!("cannot create backup {}", backup.display()))?;
    backup_file.write_all(&original)?;
    backup_file.sync_all()?;

    let temporary = options
        .config
        .with_file_name(format!("{file_name}.tmp-{}", std::process::id()));
    fs::write(&temporary, new_text.as_bytes())
        .with_context(|| format!("cannot write {}", temporary.display()))?;
    fs::rename(&temporary, &options.config)
        .with_context(|| format!("cannot replace {}", options.config.display()))?;

    writeln!(
        out,
        "Migrated {} record(s) into {}; {} already present.",
        plan.records.len(),
        options.store.display(),
        plan.already_present.len()
    )?;
    writeln!(
        out,
        "Registered {} owner(s) in durable state.",
        plan.owners.len()
    )?;
    writeln!(
        out,
        "Backup of the previous daemon.json: {}",
        backup.display()
    )?;
    writeln!(
        out,
        "Rollback: copy {} back over {} (the old stores were not modified).",
        backup.display(),
        options.config.display()
    )?;
    Ok(())
}

/// The daemon.json text after the switch: top-level `store` and `key_file`
/// point at the shared pair. SOPS identities lose their per-identity fields.
/// A combined identity (store + backend) keeps its backend and gets the shared
/// store as its explicit `store`, because the SOPS source rule needs one.
/// Backend-only identities and every other key are kept as they are.
fn shared_config_text(raw: &Value, store: &Path, key_file: &Path) -> Result<String> {
    let mut value = raw.clone();
    let root = value
        .as_object_mut()
        .context("daemon.json must be a JSON object")?;
    // The SOPS source rule depends on the shared store of the file as it was.
    let had_shared_store = root.get("store").is_some_and(|shared| !shared.is_null());
    let store_text = setup::path_text(store)?;
    root.insert("store".to_owned(), Value::String(store_text.clone()));
    root.insert(
        "key_file".to_owned(),
        Value::String(setup::path_text(key_file)?),
    );
    if let Some(identities) = root.get_mut("identities").and_then(Value::as_object_mut) {
        for item in identities.values_mut() {
            let Some(fields) = item.as_object_mut() else {
                continue;
            };
            let has_backend = fields
                .get("backend")
                .is_some_and(|backend| !backend.is_null());
            let store_set = fields
                .get("store")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty());
            if !has_sops_source(store_set, has_backend, had_shared_store) {
                continue;
            }
            for field in PER_IDENTITY_FIELDS {
                fields.remove(field);
            }
            if has_backend {
                fields.insert("store".to_owned(), Value::String(store_text.clone()));
            }
        }
    }
    Ok(format!("{}\n", serde_json::to_string_pretty(&value)?))
}

/// Transfers that must finish before the switch: ownership transfers in
/// progress, outgoing transfers not yet complete or still cleaning up, and
/// incoming transfers not yet finished.
fn pending_transfers(state: &CoordinationState) -> usize {
    let open =
        |phase: TransferPhase| !matches!(phase, TransferPhase::Complete | TransferPhase::Cancelled);
    let outgoing = state
        .outgoing
        .values()
        .filter(|transfer| transfer.cleanup_pending || open(transfer.phase))
        .count();
    let incoming = state
        .incoming
        .values()
        .filter(|transfer| open(transfer.phase))
        .count();
    let ownership = state
        .authorization
        .entries
        .values()
        .filter(|entry| entry.pending.is_some())
        .count();
    outgoing + incoming + ownership
}

/// Credential IDs in `<root>/credentials`, sorted. Names that are not UUID
/// JSON files are ignored, as `list` ignores them.
fn record_ids(root: &Path) -> Result<Vec<Uuid>> {
    let dir = root.join("credentials");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", dir.display()));
        }
    };
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(stem) = name.to_str().and_then(|name| name.strip_suffix(".json")) else {
            continue;
        };
        if let Ok(id) = Uuid::parse_str(stem) {
            ids.push(id);
        }
    }
    ids.sort();
    Ok(ids)
}

fn canonical_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

