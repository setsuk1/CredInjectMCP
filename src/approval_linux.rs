//! Linux approval prompt: `pkexec` + polkit action `dev.credinject.approve`.
//!
//! Everything that decides anything is a pure function (sanitizer, install checks,
//! peer verification, reply handling, exit-code mapping) so it is unit-tested on
//! every platform. Only the socket / process plumbing is Linux-only.
//!
//! Only an `allow` reply received over the per-request socket, from a connection
//! whose peer is uid 0 with the pid of the pkexec child we spawned (pkexec
//! execve()s the helper in place and we hold the child unreaped, so the pid
//! cannot be reused) and that carries the matching one-time nonce, ever yields
//! `ApprovalOutcome::Allow`. An unprivileged daemon cannot read the exe link of
//! a root process, so the image is deliberately not checked.

use super::ApprovalOutcome;
use crate::model::{ApprovalMode, ApprovalPolicy};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;

#[path = "approval_helper_core.rs"]
pub(crate) mod helper_core;

pub(crate) const DEFAULT_HELPER: &str = "/usr/libexec/credinject-approve";
pub(crate) const POLICY_FILE: &str = "/usr/share/polkit-1/actions/dev.credinject.approve.policy";
pub(crate) const PKEXEC_CANDIDATES: [&str; 2] = ["/usr/bin/pkexec", "/bin/pkexec"];
const MAX_FIELD_CHARS: usize = 120;
const MAX_TARGET_CHARS: usize = 200;

// ---------------------------------------------------------------- sanitizer

fn is_display_hazard(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' // Arabic letter mark
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}' // zero width, LRM, RLM
            | '\u{202A}'..='\u{202E}' // bidi embeddings / overrides
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}' // bidi isolates, deprecated formatting
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
        )
}

/// Makes text safe to show in a polkit dialog: control and bidi characters are
/// removed, whitespace runs collapse to one space, double quotes become single
/// quotes, and the result is capped at `max_chars` characters (with `...`).
pub(crate) fn sanitize_summary(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for c in input.chars() {
        if is_display_hazard(c) {
            if matches!(c, '\n' | '\r' | '\t') {
                pending_space = true;
            }
            continue;
        }
        if c.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space && !out.is_empty() {
            out.push(' ');
        }
        pending_space = false;
        out.push(if c == '"' { '\'' } else { c });
    }
    if out.is_empty() {
        return "-".into();
    }
    if out.chars().count() > max_chars {
        if max_chars < 3 {
            return out.chars().take(max_chars).collect();
        }
        let keep = max_chars.saturating_sub(3);
        let mut cut: String = out.chars().take(keep).collect();
        while cut.ends_with(' ') {
            cut.pop();
        }
        cut.push_str("...");
        return cut;
    }
    out
}

pub(crate) fn mode_label(policy: &ApprovalPolicy) -> String {
    match policy.mode {
        ApprovalMode::EveryUse => "once".into(),
        ApprovalMode::Window => format!("window:{}", policy.minutes.unwrap_or(1)),
    }
}

/// Arguments after the pkexec program: helper path, then the helper's flags.
/// The nonce is deliberately not an input: it never reaches a command line.
pub(crate) fn build_pkexec_args(
    helper: &Path,
    socket: &Path,
    credential: &str,
    operation: &str,
    target: &str,
    identity: &str,
    policy: &ApprovalPolicy,
) -> Vec<OsString> {
    // Each part is sanitized first (which removes double quotes), then quoted, so
    // Agent text cannot fake a flag or a closing quote inside $(command_line).
    let target = format!(
        "\"{}\" (identity \"{}\")",
        sanitize_summary(target, MAX_TARGET_CHARS),
        sanitize_summary(identity, MAX_FIELD_CHARS),
    );
    vec![
        helper.as_os_str().to_owned(),
        "--socket".into(),
        socket.as_os_str().to_owned(),
        "--cred".into(),
        sanitize_summary(credential, MAX_FIELD_CHARS).into(),
        "--op".into(),
        sanitize_summary(operation, MAX_FIELD_CHARS).into(),
        "--target".into(),
        target.into(),
        "--mode".into(),
        mode_label(policy).into(),
    ]
}

pub(crate) fn runtime_dir_ok(runtime_dir: &Path, uid: u32) -> bool {
    runtime_dir == Path::new(&format!("/run/user/{uid}"))
}

/// The runtime directory itself must be a real directory private to the user.
pub(crate) fn runtime_dir_private(facts: &FileFacts, uid: u32) -> bool {
    helper_core::user_dir_secure(facts, uid)
}

pub(crate) fn socket_path(runtime_dir: &Path, random_hex: &str) -> PathBuf {
    runtime_dir.join(format!(
        "{}{random_hex}{}",
        helper_core::SOCKET_PREFIX,
        helper_core::SOCKET_SUFFIX
    ))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

// ---------------------------------------------------------- install checks

pub(crate) use helper_core::FileFacts;

/// Helper must be a root-owned regular executable file that nobody but root can
/// write, inside a root-owned directory that nobody but root can write.
pub(crate) fn helper_install_secure(file: &FileFacts, parent: &FileFacts) -> bool {
    file.is_regular
        && file.uid == 0
        && file.mode & 0o022 == 0
        && file.mode & 0o111 != 0
        && file.mode & 0o6000 == 0 // never setuid/setgid: it would bypass polkit
        && !file.is_symlink
        && helper_core::root_dir_secure(parent)
}

/// The configured helper path itself must be a regular file, not a symlink
/// (checked before canonicalizing, so a planted link is never followed).
pub(crate) fn configured_helper_ok(file: &FileFacts) -> bool {
    file.is_regular && !file.is_symlink
}

/// pkexec is setuid by design, so only ownership, write bits and the execute bit
/// are checked; its directories must be root-secure too (checked by the caller).
pub(crate) fn pkexec_secure(file: &FileFacts) -> bool {
    root_owned_file(file) && file.mode & 0o111 != 0 && !file.is_symlink
}

/// The daemon must not run as root: pkexec would not prompt root at all.
pub(crate) fn daemon_uid_ok(euid: u32) -> bool {
    helper_core::pkexec_uid_ok(euid)
}

/// A root-owned regular file that nobody but root can write (policy file, pkexec).
pub(crate) fn root_owned_file(file: &FileFacts) -> bool {
    file.is_regular && !file.is_symlink && file.uid == 0 && file.mode & 0o022 == 0
}

// ------------------------------------------------------------ peer + reply

#[derive(Clone, Debug)]
pub(crate) struct PeerInfo {
    pub uid: u32,
    pub pid: Option<i32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerVerdict {
    Accept,
    RejectUid,
    RejectPid,
}

/// `child_pid` is the pid of the still-unreaped pkexec child (`None` once it has
/// exited, in which case every peer is rejected).
pub(crate) fn verify_peer(peer: &PeerInfo, child_pid: Option<u32>) -> PeerVerdict {
    if peer.uid != 0 {
        return PeerVerdict::RejectUid;
    }
    let peer_pid = peer.pid.and_then(|pid| u32::try_from(pid).ok());
    match (peer_pid, child_pid) {
        (Some(peer), Some(child)) if peer == child => PeerVerdict::Accept,
        _ => PeerVerdict::RejectPid,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReplyVerdict {
    Allow,
    Deny,
    Ignore,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    nonce: String,
    decision: String,
}

/// Tracks the single answer a request may receive.
pub(crate) struct ReplyState {
    nonce_hex: String,
    answered: bool,
}

impl ReplyState {
    pub(crate) fn new(nonce: &[u8; 16]) -> Self {
        Self {
            nonce_hex: hex(nonce),
            answered: false,
        }
    }

    pub(crate) fn nonce_hex(&self) -> &str {
        &self.nonce_hex
    }

    /// `verified` is the result of `verify_peer == Accept` for the connection
    /// the line came from. Anything unverified, malformed, with a wrong nonce, or
    /// arriving after the first valid answer is ignored.
    pub(crate) fn accept(&mut self, verified: bool, line: &[u8]) -> ReplyVerdict {
        if !verified || self.answered || line.len() > helper_core::MAX_LINE {
            return ReplyVerdict::Ignore;
        }
        let Ok(reply) = serde_json::from_slice::<Reply>(line) else {
            return ReplyVerdict::Ignore;
        };
        if !bool::from(reply.nonce.as_bytes().ct_eq(self.nonce_hex.as_bytes())) {
            return ReplyVerdict::Ignore;
        }
        let verdict = match reply.decision.as_str() {
            "allow" => ReplyVerdict::Allow,
            "deny" => ReplyVerdict::Deny,
            _ => return ReplyVerdict::Ignore,
        };
        self.answered = true;
        verdict
    }
}

// ------------------------------------------------------------ exit mapping

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExitDisposition {
    Deny,
    Unavailable,
    AwaitSocket,
}

/// pkexec: 126 = not authorized / dialog dismissed, 127 = could not obtain
/// authorization (no agent, ...), 0 = the helper ran and returned successfully.
pub(crate) fn pkexec_exit(code: Option<i32>) -> ExitDisposition {
    match code {
        Some(126) => ExitDisposition::Deny,
        Some(0) => ExitDisposition::AwaitSocket,
        _ => ExitDisposition::Unavailable,
    }
}

/// Final decision from the (at most one) verified socket answer and what is known
/// about pkexec's exit. An Allow contradicted by a pkexec failure fails closed.
pub(crate) fn resolve_outcome(
    socket: Option<ReplyVerdict>,
    exit: Option<Option<i32>>,
) -> ApprovalOutcome {
    let exit_failed = matches!(exit, Some(code) if code != Some(0));
    match socket {
        Some(ReplyVerdict::Allow) if !exit_failed => ApprovalOutcome::Allow,
        Some(ReplyVerdict::Deny) => ApprovalOutcome::Deny,
        _ => match exit {
            Some(code) => match pkexec_exit(code) {
                ExitDisposition::Deny => ApprovalOutcome::Deny,
                _ => ApprovalOutcome::Unavailable,
            },
            None => ApprovalOutcome::Unavailable,
        },
    }
}

#[cfg(target_os = "linux")]
#[allow(unused_imports)] // only used by non-test platform_approver
pub(crate) use linux::LinuxApprover;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::approval::{ApprovalPrompt, Approver};
    use async_trait::async_trait;
    use std::{process::Stdio, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
        process::Command,
        task::JoinSet,
        time::{Instant, sleep_until, timeout},
    };

    /// Backstop only; the gate drops the request at its own (shorter) deadline.
    const HARD_CAP: Duration = Duration::from_secs(130);
    const CONNECTION_STEP: Duration = Duration::from_secs(10);
    const POST_EXIT_GRACE: Duration = Duration::from_secs(1);
    const MAX_CONNECTIONS: usize = 8;

    pub(crate) struct LinuxApprover {
        helper: PathBuf,
    }

    impl LinuxApprover {
        pub(crate) fn new() -> Self {
            Self {
                helper: PathBuf::from(DEFAULT_HELPER),
            }
        }

        pub(crate) fn with_helper(helper: PathBuf) -> Self {
            Self { helper }
        }

    }

    fn facts(path: &Path) -> Option<FileFacts> {
        std::fs::symlink_metadata(path)
            .ok()
            .map(|m| helper_core::facts_of(&m))
    }

    fn ancestors_ok(path: &Path) -> bool {
        helper_core::ancestors_root_secure(path, &facts)
    }

    fn installed_helper(configured: &Path) -> Option<PathBuf> {
        if !configured_helper_ok(&facts(configured)?) || !ancestors_ok(configured) {
            return None;
        }
        let real = std::fs::canonicalize(configured).ok()?;
        if !helper_install_secure(&facts(&real)?, &facts(real.parent()?)?) || !ancestors_ok(&real) {
            return None;
        }
        let policy = Path::new(POLICY_FILE);
        if !root_owned_file(&facts(policy)?) || !ancestors_ok(policy) {
            return None;
        }
        Some(real)
    }

    fn pkexec_path() -> Option<PathBuf> {
        PKEXEC_CANDIDATES
            .iter()
            .map(Path::new)
            .find(|path| facts(path).is_some_and(|f| pkexec_secure(&f)) && ancestors_ok(path))
            .map(Path::to_path_buf)
    }

    fn random_16() -> Option<[u8; 16]> {
        use std::io::Read;
        let mut bytes = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .ok()?
            .read_exact(&mut bytes)
            .ok()?;
        Some(bytes)
    }

    struct SocketCleanup(PathBuf);

    impl Drop for SocketCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    async fn read_line_bounded(stream: &mut UnixStream) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while line.len() < helper_core::MAX_LINE {
            if stream.read(&mut byte).await.ok()? != 1 {
                return None;
            }
            if byte[0] == b'\n' {
                return Some(line);
            }
            line.push(byte[0]);
        }
        None
    }

    /// Runs the nonce exchange with a peer already verified in the accept arm.
    /// Returns the raw reply line; the caller feeds it to `ReplyState`. Runs as its
    /// own task so a slow peer never delays pkexec exit or deadline handling.
    async fn handle_connection(mut stream: UnixStream, nonce_hex: String) -> Option<Vec<u8>> {
        let exchange = async {
            stream
                .write_all(format!("{nonce_hex}\n").as_bytes())
                .await
                .ok()?;
            read_line_bounded(&mut stream).await
        };
        timeout(CONNECTION_STEP, exchange).await.ok()?
    }

    #[async_trait]
    impl Approver for LinuxApprover {
        async fn ask(&self, prompt: &ApprovalPrompt) -> ApprovalOutcome {
            // SAFETY: geteuid has no preconditions and cannot fail.
            let uid = unsafe { libc::geteuid() };
            if !daemon_uid_ok(uid) {
                return ApprovalOutcome::Unavailable;
            }
            let Some(helper) = installed_helper(&self.helper) else {
                return ApprovalOutcome::Unavailable;
            };
            let Some(pkexec) = pkexec_path() else {
                return ApprovalOutcome::Unavailable;
            };
            let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) else {
                return ApprovalOutcome::Unavailable;
            };
            if !runtime_dir_ok(&runtime, uid)
                || !facts(&runtime).is_some_and(|f| runtime_dir_private(&f, uid))
                || !ancestors_ok(&runtime)
            {
                return ApprovalOutcome::Unavailable;
            }
            let (Some(nonce), Some(random)) = (random_16(), random_16()) else {
                return ApprovalOutcome::Unavailable;
            };
            // The runtime directory is verified private (0700, ours), so the brief
            // window before chmod below is not reachable by other users.
            let socket = socket_path(&runtime, &hex(&random));
            let Ok(listener) = UnixListener::bind(&socket) else {
                return ApprovalOutcome::Unavailable;
            };
            let _cleanup = SocketCleanup(socket.clone());
            {
                use std::os::unix::fs::PermissionsExt;
                if std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
                    .is_err()
                {
                    return ApprovalOutcome::Unavailable;
                }
            }

            let mut command = Command::new(&pkexec);
            command
                .args(build_pkexec_args(
                    &helper,
                    &socket,
                    &prompt.credential_name,
                    prompt.operation.as_str(),
                    &prompt.target,
                    &prompt.principal,
                    &prompt.policy,
                ))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            // SAFETY: setsid is async-signal-safe and the closure touches no
            // shared state. Dropping the controlling terminal keeps pkexec from
            // falling back to a text password prompt.
            unsafe {
                command.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
            let Ok(mut child) = command.spawn() else {
                return ApprovalOutcome::Unavailable;
            };

            let mut state = ReplyState::new(&nonce);
            let deadline = Instant::now() + HARD_CAP;
            let mut exit: Option<Option<i32>> = None;
            let mut grace: Option<Instant> = None;
            // Dropping the set aborts any connection task still running.
            let mut connections: JoinSet<Option<Vec<u8>>> = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            return ApprovalOutcome::Unavailable;
                        };
                        // Verify before the connection takes a task slot: uid 0 and the
                        // pid of our own unreaped pkexec child (None once it exited).
                        let Ok(cred) = stream.peer_cred() else { continue };
                        let peer = PeerInfo { uid: cred.uid(), pid: cred.pid() };
                        if verify_peer(&peer, child.id()) == PeerVerdict::Accept
                            && connections.len() < MAX_CONNECTIONS
                        {
                            connections.spawn(handle_connection(
                                stream, state.nonce_hex().to_owned(),
                            ));
                        }
                    }
                    Some(done) = connections.join_next(), if !connections.is_empty() => {
                        if let Ok(Some(line)) = done {
                            match state.accept(true, &line) {
                                ReplyVerdict::Ignore => {}
                                verdict => {
                                    if exit.is_none()
                                        && let Ok(Ok(status)) = timeout(POST_EXIT_GRACE, child.wait()).await
                                    {
                                        exit = Some(status.code());
                                    }
                                    return resolve_outcome(Some(verdict), exit);
                                }
                            }
                        }
                    }
                    status = child.wait(), if exit.is_none() => {
                        let code = status.ok().and_then(|s| s.code());
                        exit = Some(code);
                        match pkexec_exit(code) {
                            ExitDisposition::AwaitSocket => {
                                grace = Some(Instant::now() + POST_EXIT_GRACE);
                            }
                            _ => return resolve_outcome(None, exit),
                        }
                    }
                    _ = sleep_until(grace.unwrap_or(deadline)), if grace.is_some() => {
                        if connections.is_empty() {
                            return resolve_outcome(None, exit);
                        }
                        grace = Some(Instant::now() + POST_EXIT_GRACE);
                    }
                    _ = sleep_until(deadline) => {
                        return ApprovalOutcome::TimedOut;
                    }
                }
            }
        }
    }
}

