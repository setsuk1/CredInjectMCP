//! Root approval helper started by `pkexec` (polkit action `dev.credinject.approve`).
//!
//! polkit has already authenticated an administrator when this process starts, so
//! its only job is to tell the daemon "allow" over the per-request socket. It has
//! no UI, reads no files, starts no child processes and ignores its environment
//! except `PKEXEC_UID`, which pkexec itself sets.

#[path = "../approval_helper_core.rs"]
mod helper_core;

#[cfg(target_os = "linux")]
fn run() -> Result<(), u8> {
    use std::{
        io::{Read, Write},
        os::fd::AsRawFd,
        os::unix::{fs::FileTypeExt, fs::MetadataExt, fs::OpenOptionsExt, net::UnixStream},
        time::Duration,
    };

    let args = helper_core::parse_args(std::env::args_os().skip(1)).ok_or(2u8)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return Err(3);
    }
    let uid: u32 = std::env::var("PKEXEC_UID")
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or(4u8)?;
    if !helper_core::pkexec_uid_ok(uid) {
        return Err(4);
    }
    let socket = helper_core::validate_socket_path(&args.socket, uid).ok_or(5u8)?;
    let name = socket
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(5u8)?
        .to_owned();

    // /run and /run/user must be root-only-writable real directories. The user
    // directory is then pinned with O_PATH|O_NOFOLLOW|O_DIRECTORY and checked with
    // fstat, and everything after that goes through the pinned descriptor
    // (/proc/self/fd/<fd>/<name>), so swapping path components afterwards cannot
    // redirect the connection. The leaf may still be swapped for another socket
    // owned by the same user; that is harmless because the server's SO_PEERCRED
    // uid must equal PKEXEC_UID and the daemon only trusts a reply that carries
    // its own nonce.
    let lookup = |p: &str| {
        std::fs::symlink_metadata(p)
            .ok()
            .map(|m| helper_core::facts_of(&m))
    };
    let run = lookup("/run").ok_or(14u8)?;
    let run_user = lookup("/run/user").ok_or(14u8)?;
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(format!("/run/user/{uid}"))
        .map_err(|_| 15u8)?;
    let dir_facts = helper_core::facts_of(&dir.metadata().map_err(|_| 15u8)?);
    if !helper_core::socket_chain_ok(&run, &run_user, &dir_facts, uid) {
        return Err(16);
    }
    let pinned = format!("/proc/self/fd/{}/{name}", dir.as_raw_fd());
    let meta = std::fs::symlink_metadata(&pinned).map_err(|_| 6u8)?;
    if !meta.file_type().is_socket() || meta.uid() != uid {
        return Err(7);
    }
    let mut stream = UnixStream::connect(&pinned).map_err(|_| 8u8)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| 9u8)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| 9u8)?;

    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    {
        // SAFETY: `cred` and `len` are valid for the duration of the call.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() || cred.uid != uid {
            return Err(10);
        }
    }

    let mut line = Vec::with_capacity(helper_core::MAX_LINE);
    let mut byte = [0u8; 1];
    while line.len() < helper_core::MAX_LINE {
        match stream.read(&mut byte) {
            Ok(1) => {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            _ => return Err(11),
        }
    }
    let nonce = helper_core::parse_nonce_line(&line).ok_or(12u8)?;
    stream
        .write_all(helper_core::allow_reply(&nonce).as_bytes())
        .map_err(|_| 13u8)?;
    stream.flush().map_err(|_| 13u8)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(match run() {
        Ok(()) => 0,
        Err(code) => i32::from(code),
    });
}

#[cfg(not(target_os = "linux"))]
fn main() {
    // The polkit helper exists only on Linux.
    std::process::exit(1);
}
