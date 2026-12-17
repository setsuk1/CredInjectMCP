//! Pure, std-only logic shared by the root approval helper (`credinject-approve`)
//! and the daemon. It performs no I/O, so it compiles on
//! every platform.
#![allow(dead_code)]

use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

pub const SOCKET_PREFIX: &str = "credinject-approval-";
pub const SOCKET_SUFFIX: &str = ".sock";
pub const RANDOM_HEX_LEN: usize = 32;
/// Upper bound for one protocol line (nonce request or reply).
pub const MAX_LINE: usize = 256;

#[derive(Debug, Eq, PartialEq)]
pub struct HelperArgs {
    pub socket: PathBuf,
}

/// Parses `--socket <path> [--cred v] [--op v] [--target v] [--mode v]`.
/// Only `--socket` matters to the helper; the other values exist so the polkit
/// dialog can display them. Unknown flags, repeated flags and a missing socket
/// are rejected.
pub fn parse_args<I: IntoIterator<Item = OsString>>(args: I) -> Option<HelperArgs> {
    let mut iter = args.into_iter();
    let mut socket = None;
    let mut seen: Vec<String> = Vec::new();
    while let Some(flag) = iter.next() {
        let flag = flag.into_string().ok()?;
        if !matches!(
            flag.as_str(),
            "--socket" | "--cred" | "--op" | "--target" | "--mode"
        ) {
            return None;
        }
        if seen.contains(&flag) {
            return None;
        }
        let value = iter.next()?;
        if flag == "--socket" {
            socket = Some(PathBuf::from(&value));
        }
        seen.push(flag);
    }
    Some(HelperArgs { socket: socket? })
}

/// Accepts only `/run/user/<uid>/credinject-approval-<32 lowercase hex>.sock`
/// with no `..` or other path tricks, and returns the canonical path.
pub fn validate_socket_path(path: &Path, uid: u32) -> Option<PathBuf> {
    let mut components = path.components();
    if components.next()? != Component::RootDir {
        return None;
    }
    let uid_text = uid.to_string();
    let expected = ["run", "user", uid_text.as_str()];
    for want in expected {
        match components.next()? {
            Component::Normal(part) if part == want => {}
            _ => return None,
        }
    }
    let Component::Normal(file) = components.next()? else {
        return None;
    };
    if components.next().is_some() {
        return None;
    }
    let file = file.to_str()?;
    let middle = file
        .strip_prefix(SOCKET_PREFIX)?
        .strip_suffix(SOCKET_SUFFIX)?;
    if middle.len() != RANDOM_HEX_LEN
        || !middle
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some(PathBuf::from(format!("/run/user/{uid_text}/{file}")))
}

/// A nonce request line is exactly 32 lowercase hex characters plus `\n`.
pub fn parse_nonce_line(line: &[u8]) -> Option<String> {
    let line = line.strip_suffix(b"\n")?;
    if line.len() != RANDOM_HEX_LEN
        || !line
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    String::from_utf8(line.to_vec()).ok()
}

pub fn allow_reply(nonce_hex: &str) -> String {
    format!("{{\"nonce\":\"{nonce_hex}\",\"decision\":\"allow\"}}\n")
}

/// File metadata reduced to what the security checks need, so every check is a
/// pure function.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileFacts {
    pub uid: u32,
    pub mode: u32,
    pub is_regular: bool,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// Facts from `symlink_metadata` (or `fstat` on an `O_PATH` descriptor).
#[cfg(unix)]
pub fn facts_of(meta: &std::fs::Metadata) -> FileFacts {
    use std::os::unix::fs::MetadataExt;
    FileFacts {
        uid: meta.uid(),
        mode: meta.mode(),
        is_regular: meta.is_file(),
        is_dir: meta.is_dir(),
        is_symlink: meta.file_type().is_symlink(),
    }
}

/// A real directory owned by root that only root can modify.
pub fn root_dir_secure(f: &FileFacts) -> bool {
    f.is_dir && !f.is_symlink && f.uid == 0 && f.mode & 0o022 == 0
}

/// A real directory owned by `uid` that nobody else can enter or modify.
pub fn user_dir_secure(f: &FileFacts, uid: u32) -> bool {
    f.is_dir && !f.is_symlink && f.uid == uid && f.mode & 0o077 == 0
}

/// The helper never acts for root: pkexec run by root would not prompt at all.
pub fn pkexec_uid_ok(uid: u32) -> bool {
    uid != 0
}

/// Every ancestor directory of an absolute `path` must be root-secure.
pub fn ancestors_root_secure(path: &Path, lookup: &dyn Fn(&Path) -> Option<FileFacts>) -> bool {
    if !path.has_root() {
        return false;
    }
    path.ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
        .all(|p| lookup(p).is_some_and(|f| root_dir_secure(&f)))
}

/// `/run` and `/run/user` root-secure, `/run/user/<uid>` private to `uid`.
pub fn socket_chain_ok(
    run: &FileFacts,
    run_user: &FileFacts,
    user_dir: &FileFacts,
    uid: u32,
) -> bool {
    pkexec_uid_ok(uid)
        && root_dir_secure(run)
        && root_dir_secure(run_user)
        && user_dir_secure(user_dir, uid)
}

