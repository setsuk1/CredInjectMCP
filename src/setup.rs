//! `credinject setup`: one step that creates the age key, the shared SOPS
//! store, the state store and the trusted `daemon.json` that points every
//! identity at them. Existing keys, stores and configuration files are never
//! overwritten, so repeating the command is safe.

use crate::{
    configured_public_recipient, default_config_dir_in, expand_user_path, generate_age_identity,
    store::SopsFileStore, tools,
};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

/// Identities written to `daemon.json`. All of them share one store and one key.
const SETUP_IDENTITIES: [&str; 4] = ["claude", "codex", "opencode", "agy"];

const SOPS_NOT_FOUND: &str = "cannot start sops (looked up next to credinject or on PATH): install SOPS and make sure sops is on PATH";

pub(crate) struct SetupOptions {
    /// Directory of the default `daemon.json`, normally `~/.config/credinject`.
    pub config_dir: PathBuf,
    /// `--store`: store location instead of `<config_dir>/store`.
    pub store: Option<PathBuf>,
    /// `--key-file`: age key instead of `<config_dir>/key.txt`.
    pub key_file: Option<PathBuf>,
    /// Running credinject executable, used in the printed MCP entries.
    pub exe: PathBuf,
}

/// Every path that setup writes or reads. All are absolute.
struct Layout {
    config: PathBuf,
    store: PathBuf,
    state: PathBuf,
    key: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConfigLayout {
    Shared,
    PerIdentity,
}

pub(crate) fn absolute(path: PathBuf) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path);
    }
    Ok(std::env::current_dir()
        .context("cannot read the current folder")?
        .join(path))
}

impl SetupOptions {
    fn layout(&self) -> Result<Layout> {
        Ok(Layout {
            config: self.config_dir.join("daemon.json"),
            store: absolute(
                self.store
                    .clone()
                    .unwrap_or_else(|| self.config_dir.join("store")),
            )?,
            state: self.config_dir.join("state"),
            key: absolute(
                self.key_file
                    .clone()
                    .unwrap_or_else(|| self.config_dir.join("key.txt")),
            )?,
        })
    }
}

/// Entry point for `credinject setup [--store <dir>] [--key-file <file>]`.
pub(crate) async fn run_cli(
    store: Option<PathBuf>,
    key_file: Option<PathBuf>,
    config: Option<PathBuf>,
) -> Result<()> {
    if config.is_some() {
        bail!(
            "setup writes its own daemon.json in the default location; remove --config or edit that file"
        );
    }
    let home =
        dirs::home_dir().context("cannot find the home folder for the default configuration")?;
    let config_dir = default_config_dir_in(&home);
    let options = SetupOptions {
        config_dir,
        store: store.map(expand_user_path),
        key_file: key_file.map(expand_user_path),
        exe: std::env::current_exe().context("cannot find the running credinject executable")?,
    };
    run_setup(&options, &mut std::io::stdout()).await
}

pub(crate) async fn run_setup<W: Write>(options: &SetupOptions, out: &mut W) -> Result<()> {
    let layout = options.layout()?;
    // Read the configuration first: a damaged file stops setup before anything is written.
    let existing_config = read_existing_config(&layout.config)?;
    check_sops().await?;

    prepare_encrypted_roots(
        &layout.key,
        &[layout.store.as_path(), layout.state.as_path()],
        out,
    )
    .await?;

    match existing_config {
        Some(value) => match config_layout(&value) {
            ConfigLayout::Shared => writeln!(
                out,
                "{} already uses the shared layout; left unchanged.",
                layout.config.display()
            )?,
            ConfigLayout::PerIdentity => writeln!(
                out,
                "{} uses per-identity stores; left unchanged. `credinject migrate-store` converts per-identity layouts to the shared layout.",
                layout.config.display()
            )?,
        },
        None => {
            write_config(&layout)?;
            writeln!(out, "Configuration written: {}", layout.config.display())?;
        }
    }

    writeln!(out, "Store: {}", layout.store.display())?;
    writeln!(out, "State store: {}", layout.state.display())?;
    writeln!(out, "Age private identity: {}", layout.key.display())?;
    print_mcp_entries(out, &options.exe)?;
    writeln!(out, "Next: credinject add --interactive")?;
    Ok(())
}

/// Creates the age key when it is missing, refuses roots initialized for another
/// recipient, and initializes each missing root. Existing keys and stores are
/// never modified. Returns the public recipient of `key`.
pub(crate) async fn prepare_encrypted_roots<W: Write>(
    key: &Path,
    roots: &[&Path],
    out: &mut W,
) -> Result<String> {
    let key_exists = fs::symlink_metadata(key).is_ok();
    if !key_exists {
        // Without the key, an existing store cannot be opened. Creating a new
        // key next to it would only orphan that store, so refuse instead.
        for root in roots {
            if root.join(".recipients").exists() {
                bail!(foreign_recipient_message(root));
            }
        }
        generate_age_identity(Some(key)).await?;
    }
    let recipient = configured_public_recipient(Some(key)).await?;
    for root in roots {
        if root.join(".recipients").exists() {
            let store = SopsFileStore::new(root.to_path_buf(), Some(key.to_path_buf()));
            if !store.recipients().await?.contains(&recipient) {
                bail!(foreign_recipient_message(root));
            }
        }
    }
    for root in roots {
        if root.join(".recipients").exists() {
            writeln!(
                out,
                "Existing encrypted Store at {} is already configured; left unchanged.",
                root.display()
            )?;
        } else {
            let store = SopsFileStore::new(root.to_path_buf(), Some(key.to_path_buf()));
            store.initialize(std::slice::from_ref(&recipient)).await?;
            writeln!(out, "Encrypted Store initialized at {}.", root.display())?;
        }
    }
    Ok(recipient)
}

fn foreign_recipient_message(root: &Path) -> String {
    format!(
        "{} is initialized for another age recipient; choose its matching --key-file or a different --store; original files were not modified",
        root.display()
    )
}

async fn check_sops() -> Result<()> {
    // A successful init with no SOPS executable is a trap for beginners:
    // verify it now rather than reporting setup success and failing on add.
    let output = tokio::process::Command::new(tools::program("sops"))
        .arg("--version")
        .output()
        .await
        .context(SOPS_NOT_FOUND)?;
    if !output.status.success() {
        bail!("SOPS could not start; install or repair sops before setup");
    }
    Ok(())
}

fn read_existing_config(path: &Path) -> Result<Option<Value>> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map(Some).with_context(|| {
            format!(
                "{} is not valid JSON; fix or move it, nothing was changed",
                path.display()
            )
        }),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Shared layout: a top-level `store` and no identity that sets a different
/// store. A combined identity may name the shared store itself.
pub(crate) fn config_layout(value: &Value) -> ConfigLayout {
    let top_store = value.get("store").filter(|store| !store.is_null());
    let identity_sets_store = value
        .get("identities")
        .and_then(Value::as_object)
        .is_some_and(|items| {
            items.values().any(|item| {
                item.get("store")
                    .is_some_and(|store| Some(store) != top_store)
            })
        });
    if top_store.is_some() && !identity_sets_store {
        ConfigLayout::Shared
    } else {
        ConfigLayout::PerIdentity
    }
}

pub(crate) fn path_text(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))
}

fn shared_config(layout: &Layout) -> Result<Value> {
    let key = path_text(&layout.key)?;
    let identities: Map<String, Value> = SETUP_IDENTITIES
        .iter()
        .map(|name| ((*name).to_owned(), json!({})))
        .collect();
    Ok(json!({
        "store": path_text(&layout.store)?,
        "key_file": key.clone(),
        "state_store": {
            "store": path_text(&layout.state)?,
            "key_file": key,
        },
        "identities": identities,
    }))
}

fn write_config(layout: &Layout) -> Result<()> {
    if let Some(parent) = layout.config.parent() {
        fs::create_dir_all(parent).context("cannot create the configuration folder")?;
    }
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&shared_config(layout)?)?
    );
    // create_new: never replace a file that appeared after the check above.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&layout.config)
        .with_context(|| {
            format!(
                "cannot create {} (it may have appeared during setup)",
                layout.config.display()
            )
        })?;
    file.write_all(text.as_bytes())
        .with_context(|| format!("cannot write {}", layout.config.display()))?;
    Ok(())
}

fn mcp_entry(command: &str, identity: &str) -> Result<String> {
    Ok(format!(
        r#"{{"command": {}, "args": ["serve", "{identity}"]}}"#,
        serde_json::to_string(command)?
    ))
}

fn print_mcp_entries<W: Write>(out: &mut W, exe: &Path) -> Result<()> {
    let command = path_text(exe)?;
    let (first, others) = SETUP_IDENTITIES
        .split_first()
        .context("no setup identities")?;
    writeln!(
        out,
        "MCP entry for {first} (paste into the agent's MCP configuration):"
    )?;
    writeln!(out, "{}", mcp_entry(&command, first)?)?;
    for name in others {
        writeln!(out, "MCP entry for {name}: {}", mcp_entry(&command, name)?)?;
    }
    Ok(())
}

