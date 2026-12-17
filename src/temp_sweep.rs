//! Startup sweep for CredInject's private temporary directories.
//!
//! Directories are left behind only when a process dies before its `Drop`
//! handlers run. Retained HTTP roots record their owner's pid in a marker file,
//! so a root is removed as soon as that process is gone. Directories without a
//! marker (short-lived sandboxes, deployment staging) are removed after 24 h.
//! Links and reparse points are never followed or removed through.

use anyhow::{Context, Result};
use std::{
    fs,
    path::Path,
    time::{Duration, SystemTime},
};
use uuid::Uuid;

/// Prefix of every CredInject temporary directory in the system temp dir.
pub(crate) const DIR_PREFIX: &str = "credinject-";
/// Name prefix of the owner marker file inside a retained root.
pub(crate) const OWNER_MARKER_PREFIX: &str = ".credinject-owner-";
const STALE_AFTER: Duration = Duration::from_secs(24 * 60 * 60);
const OWNER_LINE_PREFIX: &str = "pid=";

/// Marker body: a human label plus the owning process id.
pub(crate) fn owner_marker_body() -> String {
    format!(
        "credinject retained root\n{OWNER_LINE_PREFIX}{}\n",
        std::process::id()
    )
}

/// Create a new owner marker inside `dir` and return its file name.
pub(crate) fn write_owner_marker(dir: &Path) -> Result<String> {
    use std::io::Write;
    let name = format!("{OWNER_MARKER_PREFIX}{}", Uuid::new_v4());
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(&name))
        .and_then(|mut marker| marker.write_all(owner_marker_body().as_bytes()))
        .context("cannot record private temporary directory owner")?;
    Ok(name)
}

/// Counts from one sweep.
#[derive(Debug, Default, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))] // serve logs failures only
pub(crate) struct SweepReport {
    pub removed: usize,
    pub kept: usize,
    pub failed: usize,
}

/// Sweep the system temp dir at `serve` start. Never fails the caller.
pub(crate) fn sweep_system_temp_dir() {
    let parent = std::env::temp_dir();
    sweep_dir(&parent, SystemTime::now());
}

/// Remove stale `credinject-*` directories directly inside `parent`.
/// `now` is passed in by the caller. Logs at most one stderr line.
pub(crate) fn sweep_dir(parent: &Path, now: SystemTime) -> SweepReport {
    let mut report = SweepReport::default();
    let mut first_error: Option<String> = None;
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) => {
            eprintln!(
                "credinject: temp sweep skipped, cannot read {}: {error}",
                parent.display()
            );
            report.failed += 1;
            return report;
        }
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with(DIR_PREFIX) {
            continue;
        }
        let path = entry.path();
        // symlink_metadata never follows links; only plain directories qualify.
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
            continue;
        }
        if !is_stale(&path, &metadata, now) {
            report.kept += 1;
            continue;
        }
        match fs::remove_dir_all(&path) {
            Ok(()) => report.removed += 1,
            Err(error) => {
                report.failed += 1;
                first_error.get_or_insert_with(|| format!("{}: {error}", path.display()));
            }
        }
    }
    if let Some(error) = first_error {
        eprintln!(
            "credinject: temp sweep could not remove {} stale director(y/ies); first: {error}",
            report.failed
        );
    }
    report
}

/// A directory is stale when its owner marker names a dead process, or, with
/// no usable marker, when it has not changed for 24 h.
fn is_stale(path: &Path, metadata: &fs::Metadata, now: SystemTime) -> bool {
    match owner_pid(path) {
        Some(pid) => !process_alive(pid),
        None => metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age >= STALE_AFTER),
    }
}

/// The pid recorded by the first regular owner marker in `dir`, if any.
fn owner_pid(dir: &Path) -> Option<u32> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(OWNER_MARKER_PREFIX)
        {
            continue;
        }
        let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            continue;
        }
        let Ok(body) = fs::read_to_string(entry.path()) else {
            continue;
        };
        if let Some(pid) = body
            .lines()
            .find_map(|line| line.strip_prefix(OWNER_LINE_PREFIX))
            .and_then(|value| value.trim().parse::<u32>().ok())
        {
            return Some(pid);
        }
    }
    None
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // Signal 0 sends nothing; EPERM still means the process exists.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError},
        System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    const ERROR_ACCESS_DENIED: u32 = 5;
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        // Access denied means the process exists but belongs to someone else.
        return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
    }
    unsafe { CloseHandle(handle) };
    true
}

