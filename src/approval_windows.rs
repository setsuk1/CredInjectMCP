//! Windows UAC approval backend (design section 6).
//!
//! The daemon first shows the owner the CredInject request, then creates a
//! single-instance named pipe whose DACL only admits elevated tokens and
//! launches its own exe elevated (`runas`) as `approval-helper --pipe <name>`.
//! The helper verifies the daemon image and answers allow with the nonce; the
//! daemon verifies the peer and accepts exactly one matching answer. Everything
//! fails closed; no error text leaves this module.

#![cfg_attr(test, allow(dead_code))]

use crate::{
    approval::{ApprovalDiagnostics, ApprovalOutcome, ApprovalPrompt, Approver},
    model::{ApprovalMode, ApprovalPromptLevel},
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, HANDLE, HWND, LPARAM, LocalFree, WAIT_OBJECT_0},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, RevertToSelf,
        SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenElevation,
        TokenIntegrityLevel,
    },
    System::{
        Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize},
        Pipes::{
            GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
            PeekNamedPipe,
        },
        Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW},
        RemoteDesktop::{
            ProcessIdToSessionId, WTSActive, WTSConnectState, WTSFreeMemory,
            WTSQuerySessionInformationW,
        },
        Threading::{
            GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, GetCurrentThreadId,
            GetExitCodeProcess, GetProcessId, OpenProcess, OpenProcessToken, OpenThreadToken,
            PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, TerminateProcess,
            WaitForSingleObject,
        },
    },
    UI::{
        Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
        WindowsAndMessaging::{
            EnumThreadWindows, IDNO, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND,
            MB_TOPMOST, MB_YESNO, MessageBoxW, PostMessageW, SW_HIDE, WM_COMMAND,
        },
    },
};

const PIPE_PREFIX: &str = r"\\.\pipe\credinject-approval-";
const HELPER_SUBCOMMAND: &str = "approval-helper";
const MAX_MESSAGE: u64 = 8192;
const MAX_IDENTITY_CHARS: usize = 80;
const MAX_NAME_CHARS: usize = 80;
const MAX_TARGET_CHARS: usize = 200;
const ERROR_CANCELLED: u32 = 1223;
const SECURITY_IDENTIFICATION_FLAG: u32 = 0x0001_0000;
const SECURITY_SQOS_PRESENT_FLAG: u32 = 0x0010_0000;
const ERROR_ACCESS_DENIED: u32 = 5;
const SECURITY_MANDATORY_HIGH_RID: u32 = 0x3000;
/// Only elevated Administrators and SYSTEM may open the approval pipe.
// A High mandatory label (S:(ML;;NW;;;HI)) was tried and is not usable: setting
// a SACL fails with ERROR_PRIVILEGE_NOT_HELD (1314) for an unelevated daemon,
// which would make every prompt Unavailable. The DACL alone is enforced.
const PIPE_SDDL: &str = "D:P(A;;GA;;;BA)(A;;GA;;;SY)";

// ---------------------------------------------------------------------------
// Pure logic: sanitization, wire messages, peer verification, preconditions.
// ---------------------------------------------------------------------------

fn is_stripped(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Strip control and bidi characters, cap the length, and quote the result.
pub(crate) fn sanitize_display(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for ch in input.chars() {
        let ch = match ch {
            '\n' | '\r' | '\t' => ' ',
            other => other,
        };
        if is_stripped(ch) {
            continue;
        }
        if count == max_chars {
            truncated = true;
            break;
        }
        out.push(if ch == '"' { '\'' } else { ch });
        count += 1;
    }
    if truncated {
        out.push_str("...");
    }
    format!("\"{out}\"")
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct PromptMessage {
    nonce: String,
    identity: String,
    credential: String,
    operation: String,
    target: String,
    mode: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct AnswerMessage {
    nonce: String,
    decision: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum HelperFailureCode {
    OwnImageUnavailable,
    ServerPidUnavailable,
    ServerImageUnavailable,
    ServerImageMismatch,
    PromptReadFailed,
    PromptMalformed,
    ReadyStatusWriteFailed,
    AnswerSerializeFailed,
    AnswerWriteFailed,
}

impl HelperFailureCode {
    fn as_str(self) -> &'static str {
        match self {
            Self::OwnImageUnavailable => "own_image_unavailable",
            Self::ServerPidUnavailable => "server_pid_unavailable",
            Self::ServerImageUnavailable => "server_image_unavailable",
            Self::ServerImageMismatch => "server_image_mismatch",
            Self::PromptReadFailed => "prompt_read_failed",
            Self::PromptMalformed => "prompt_malformed",
            Self::ReadyStatusWriteFailed => "ready_status_write_failed",
            Self::AnswerSerializeFailed => "answer_serialize_failed",
            Self::AnswerWriteFailed => "answer_write_failed",
        }
    }
}

#[derive(Deserialize, Serialize)]
struct HelperFailureMessage {
    helper_failure: HelperFailureCode,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum HelperStateCode {
    ReadyToAllow,
}

#[derive(Deserialize, Serialize)]
struct HelperStateMessage {
    helper_state: HelperStateCode,
}

fn helper_failure_message(code: HelperFailureCode) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&HelperFailureMessage {
        helper_failure: code,
    })
    .expect("fixed helper failure message serializes");
    bytes.push(b'\n');
    bytes
}

fn helper_state_message(code: HelperStateCode) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&HelperStateMessage { helper_state: code })
        .expect("fixed helper state message serializes");
    bytes.push(b'\n');
    bytes
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerRejectReason {
    ClientPidUnavailable,
    ClientTokenUnavailable,
    ClientImageUnavailable,
    ExpectedPeerUnavailable,
    PidMismatch,
    NotElevated,
    ImageMismatch,
}

impl PeerRejectReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::ClientPidUnavailable => "client_pid_unavailable",
            Self::ClientTokenUnavailable => "client_token_unavailable",
            Self::ClientImageUnavailable => "client_image_unavailable",
            Self::ExpectedPeerUnavailable => "expected_peer_unavailable",
            Self::PidMismatch => "pid_mismatch",
            Self::NotElevated => "not_elevated",
            Self::ImageMismatch => "image_mismatch",
        }
    }
}

fn build_prompt_message(nonce: &str, prompt: &ApprovalPrompt) -> PromptMessage {
    let mode = match prompt.policy.mode {
        ApprovalMode::EveryUse => "only this once".to_owned(),
        ApprovalMode::Window => format!(
            "for {} minutes allow this identity any operation on this credential",
            prompt.policy.minutes.unwrap_or(1)
        ),
    };
    PromptMessage {
        nonce: nonce.to_owned(),
        identity: sanitize_display(&prompt.principal, MAX_IDENTITY_CHARS),
        credential: sanitize_display(&prompt.credential_name, MAX_NAME_CHARS),
        operation: prompt.operation.as_str().to_owned(),
        target: sanitize_display(&prompt.target, MAX_TARGET_CHARS),
        mode,
    }
}

fn dialog_text(message: &PromptMessage, uac_followup: bool) -> String {
    let followup = if uac_followup {
        "\nAfter Yes, Windows will ask for administrator confirmation (UAC)."
    } else {
        ""
    };
    format!(
        "Identity: {}\nCredential: {}\nOperation: {}\nRequest content (supplied by the agent, not verified): {}\nApproval: {}{}\n\nYes = Allow, No = Deny",
        message.identity,
        message.credential,
        message.operation,
        message.target,
        message.mode,
        followup,
    )
}

/// Whether the pipe client's identification token shows an elevated (High
/// integrity) process. `Unreadable` means the read was denied (for example
/// standard-user UAC, where the helper runs as a different administrator); the
/// kernel-enforced pipe ACL then stands in for the token check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Elevation {
    Elevated,
    NotElevated,
    Unreadable,
}

/// The client's image path, or `Unreadable` when access was denied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ImageRead {
    Path(String),
    Unreadable,
}

/// What the daemon learned about the process on the other end of the pipe.
#[derive(Clone, Debug)]
pub(crate) struct PeerInfo {
    pub pid: u32,
    pub elevation: Elevation,
    pub image: ImageRead,
}

pub(crate) trait PeerVerifier {
    fn verify(&self, peer: &PeerInfo) -> bool;
}

fn normalize_image(path: &str) -> String {
    let trimmed = path.strip_prefix(r"\\?\").unwrap_or(path);
    trimmed.replace('/', "\\").to_lowercase()
}

/// Accepts only the process this daemon launched (same pid, whose handle is
/// held open so the pid cannot be reused), not known to be unelevated, and
/// with the daemon's own image whenever the image is readable.
pub(crate) struct ExpectedPeer {
    launched_pid: u32,
    image: String,
}

impl ExpectedPeer {
    pub(crate) fn new(launched_pid: u32, image: &str) -> Self {
        Self {
            launched_pid,
            image: normalize_image(image),
        }
    }
}

impl PeerVerifier for ExpectedPeer {
    fn verify(&self, peer: &PeerInfo) -> bool {
        self.rejection_reason(peer).is_none()
    }
}

impl ExpectedPeer {
    fn rejection_reason(&self, peer: &PeerInfo) -> Option<PeerRejectReason> {
        if self.launched_pid == 0 || self.image.is_empty() {
            return Some(PeerRejectReason::ExpectedPeerUnavailable);
        }
        if peer.pid != self.launched_pid {
            return Some(PeerRejectReason::PidMismatch);
        }
        if peer.elevation == Elevation::NotElevated {
            return Some(PeerRejectReason::NotElevated);
        }
        match &peer.image {
            ImageRead::Path(path) if normalize_image(path) != self.image => {
                Some(PeerRejectReason::ImageMismatch)
            }
            ImageRead::Path(_) | ImageRead::Unreadable => None,
        }
    }
}

/// One approval exchange over one verified connection. Accepts one answer.
pub(crate) struct Exchange {
    nonce: String,
    done: bool,
}

impl Exchange {
    /// `None` when the peer is not acceptable (the caller keeps waiting).
    pub(crate) fn begin(verifier: &dyn PeerVerifier, peer: &PeerInfo, nonce: &str) -> Option<Self> {
        verifier.verify(peer).then(|| Self {
            nonce: nonce.to_owned(),
            done: false,
        })
    }

    /// `Some(outcome)` only for the first answer with the matching nonce.
    fn on_answer(&mut self, answer: &AnswerMessage) -> Option<ApprovalOutcome> {
        if self.done {
            return None;
        }
        let matches: bool = self.nonce.as_bytes().ct_eq(answer.nonce.as_bytes()).into();
        if !matches {
            return None;
        }
        self.done = true;
        Some(if answer.decision == "allow" {
            ApprovalOutcome::Allow
        } else {
            ApprovalOutcome::Deny
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SystemFacts {
    pub elevated: bool,
    pub enable_lua: Option<u32>,
    pub consent_admin: Option<u32>,
    pub consent_user: Option<u32>,
    pub session_id: u32,
    pub session_active: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Unmet {
    DaemonElevated,
    UacDisabled,
    AdminConsentOff,
    UserConsentDenied,
    NoInteractiveSession,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PromptPath {
    Dialog,
    Uac,
}

fn check_interactive_session(facts: &SystemFacts) -> Result<(), Unmet> {
    if facts.session_id == 0 || !facts.session_active {
        return Err(Unmet::NoInteractiveSession);
    }
    Ok(())
}

pub(crate) fn check_preconditions(facts: &SystemFacts) -> Result<(), Unmet> {
    if facts.elevated {
        return Err(Unmet::DaemonElevated);
    }
    if facts.enable_lua != Some(1) {
        return Err(Unmet::UacDisabled);
    }
    if facts.consent_admin == Some(0) {
        return Err(Unmet::AdminConsentOff);
    }
    if facts.consent_user == Some(0) {
        return Err(Unmet::UserConsentDenied);
    }
    check_interactive_session(facts)
}

fn check_prompt_path(level: ApprovalPromptLevel, facts: &SystemFacts) -> Result<PromptPath, Unmet> {
    match level {
        ApprovalPromptLevel::Dialog => {
            check_interactive_session(facts)?;
            Ok(PromptPath::Dialog)
        }
        ApprovalPromptLevel::Uac => {
            check_preconditions(facts)?;
            Ok(PromptPath::Uac)
        }
    }
}

fn valid_pipe_name(name: &str) -> bool {
    name.strip_prefix(PIPE_PREFIX).is_some_and(|rest| {
        rest.len() == 32
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Parses `approval-helper --pipe <name>` (program name already skipped).
fn parse_helper_args(args: &[String]) -> Option<Result<String, ()>> {
    if args.first().map(String::as_str) != Some(HELPER_SUBCOMMAND) {
        return None;
    }
    Some(match args {
        [_, flag, name] if flag == "--pipe" && valid_pipe_name(name) => Ok(name.clone()),
        _ => Err(()),
    })
}

// ---------------------------------------------------------------------------
// Win32 plumbing.
// ---------------------------------------------------------------------------

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> Option<Self> {
        (!handle.is_null()).then_some(Self(handle))
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn token_is_elevated(token: HANDLE) -> Option<bool> {
    let mut info = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut info as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    (ok != 0).then_some(info.TokenIsElevated != 0)
}

fn current_process_elevated() -> Option<bool> {
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = OwnedHandle::new(token)?;
    token_is_elevated(token.0)
}

fn registry_dword(value: &str) -> Option<u32> {
    let key = wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
    let name = wide(value);
    let mut data = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    (status == 0).then_some(data)
}

fn session_facts() -> (u32, bool) {
    let mut session = 0u32;
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0 {
        return (0, false);
    }
    let mut buffer: windows_sys::core::PWSTR = std::ptr::null_mut();
    let mut bytes = 0u32;
    let ok = unsafe {
        WTSQuerySessionInformationW(
            std::ptr::null_mut(),
            session,
            WTSConnectState,
            &mut buffer,
            &mut bytes,
        )
    };
    if ok == 0 || buffer.is_null() {
        return (session, false);
    }
    let active = bytes as usize >= std::mem::size_of::<i32>()
        && unsafe { *(buffer as *const i32) } == WTSActive;
    unsafe { WTSFreeMemory(buffer.cast()) };
    (session, active)
}

pub(crate) fn read_system_facts() -> SystemFacts {
    let (session_id, session_active) = session_facts();
    SystemFacts {
        // Unknown elevation is treated as elevated (fail closed).
        elevated: current_process_elevated().unwrap_or(true),
        enable_lua: registry_dword("EnableLUA"),
        consent_admin: registry_dword("ConsentPromptBehaviorAdmin"),
        consent_user: registry_dword("ConsentPromptBehaviorUser"),
        session_id,
        session_active,
    }
}

/// Image path of `pid`; `Unreadable` only for access denied, `None` (reject)
/// for every other failure.
fn process_image(pid: u32) -> Result<ImageRead, u32> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let Some(process) = OwnedHandle::new(process) else {
        let error = unsafe { GetLastError() };
        return if error == ERROR_ACCESS_DENIED {
            Ok(ImageRead::Unreadable)
        } else {
            Err(error)
        };
    };
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.0, 0, buffer.as_mut_ptr(), &mut len) } == 0 {
        let error = unsafe { GetLastError() };
        return if error == ERROR_ACCESS_DENIED {
            Ok(ImageRead::Unreadable)
        } else {
            Err(error)
        };
    }
    Ok(ImageRead::Path(canonical_text(&String::from_utf16_lossy(
        &buffer[..len as usize],
    ))))
}

/// The executable to elevate: the trusted-config `approval.helper` (an existing
/// regular file, else none so the prompt is Unavailable) or the daemon's own exe.
fn helper_exe(configured: Option<&Path>, current: Option<PathBuf>) -> Option<PathBuf> {
    match configured {
        None => current,
        Some(path) => {
            let real = std::fs::canonicalize(path).ok()?;
            std::fs::metadata(&real)
                .ok()?
                .is_file()
                .then(|| path.to_path_buf())
        }
    }
}

fn canonical_text(path: &str) -> String {
    std::fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_owned())
}

/// High (or above) integrity level of a token.
fn token_integrity_is_high(token: HANDLE) -> Option<bool> {
    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if (needed as usize) < std::mem::size_of::<TOKEN_MANDATORY_LABEL>() || needed > 4096 {
        return None;
    }
    // u64 elements keep the buffer aligned for the pointer-bearing label struct.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let label = unsafe { &*(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    let sid = label.Label.Sid;
    if sid.is_null() {
        return None;
    }
    let count = unsafe { *GetSidSubAuthorityCount(sid) };
    if count == 0 {
        return None;
    }
    let rid = unsafe { *GetSidSubAuthority(sid, u32::from(count) - 1) };
    Some(rid >= SECURITY_MANDATORY_HIGH_RID)
}

enum ClientToken {
    Read(Elevation),
    Denied,
    Failed(u32),
    /// Impersonation could not be reverted: abort the whole exchange.
    RevertFailed(u32),
}

/// Reads the pipe client's identification-level token. Synchronous; reverts
/// before returning and is never held across an await.
fn pipe_client_elevation(pipe: HANDLE) -> Option<ClientToken> {
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Some(ClientToken::Failed(unsafe { GetLastError() }));
    }
    let mut token: HANDLE = std::ptr::null_mut();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } != 0;
    let open_error = (!opened).then(|| unsafe { GetLastError() });
    let denied = open_error == Some(ERROR_ACCESS_DENIED);
    let read = if opened {
        OwnedHandle::new(token).and_then(|t| {
            let elevated = token_is_elevated(t.0)?;
            let high = token_integrity_is_high(t.0)?;
            Some(if elevated && high {
                Elevation::Elevated
            } else {
                Elevation::NotElevated
            })
        })
    } else {
        None
    };
    if unsafe { RevertToSelf() } == 0 {
        return Some(ClientToken::RevertFailed(unsafe { GetLastError() }));
    }
    match (read, denied) {
        (Some(elevation), _) => Some(ClientToken::Read(elevation)),
        (None, true) => Some(ClientToken::Denied),
        (None, false) => Some(ClientToken::Failed(
            open_error.unwrap_or_else(|| unsafe { GetLastError() }),
        )),
    }
}

/// Result of looking up the connected pipe client.
pub(crate) enum PeerLookup {
    Peer(PeerInfo),
    /// Cannot be identified: drop this client and keep waiting.
    Reject(PeerRejectReason, Option<u32>),
    /// Fail closed for the whole exchange.
    Abort(PeerRejectReason, Option<u32>),
}

fn pipe_peer_info(pipe: HANDLE) -> PeerLookup {
    let mut pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 || pid == 0 {
        let error = unsafe { GetLastError() };
        return PeerLookup::Reject(PeerRejectReason::ClientPidUnavailable, Some(error));
    }
    let elevation = match pipe_client_elevation(pipe) {
        Some(ClientToken::Read(elevation)) => elevation,
        Some(ClientToken::Denied) => Elevation::Unreadable,
        Some(ClientToken::Failed(error)) => {
            return PeerLookup::Reject(PeerRejectReason::ClientTokenUnavailable, Some(error));
        }
        Some(ClientToken::RevertFailed(error)) => {
            return PeerLookup::Abort(PeerRejectReason::ClientTokenUnavailable, Some(error));
        }
        None => return PeerLookup::Reject(PeerRejectReason::ClientTokenUnavailable, None),
    };
    match process_image(pid) {
        Ok(image) => PeerLookup::Peer(PeerInfo {
            pid,
            elevation,
            image,
        }),
        Err(error) => PeerLookup::Reject(PeerRejectReason::ClientImageUnavailable, Some(error)),
    }
}

struct SecurityDescriptor(*mut core::ffi::c_void);

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn admin_only_descriptor() -> std::io::Result<SecurityDescriptor> {
    let sddl = wide(PIPE_SDDL);
    let mut descriptor = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || descriptor.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    Ok(SecurityDescriptor(descriptor))
}

/// Creates the single-instance approval pipe with the admin-only DACL.
pub(crate) fn create_approval_pipe(name: &str) -> std::io::Result<NamedPipeServer> {
    if !valid_pipe_name(name) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    let descriptor = admin_only_descriptor()?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: `attributes` and the descriptor outlive the call; the OS copies
    // the descriptor into the pipe object.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(1)
            .create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
    }
}

fn random_hex() -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut bytes = [0u8; 16];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    (status >= 0).then(|| bytes.iter().map(|b| format!("{b:02x}")).collect())
}

struct HelperProcess(HANDLE);

// SAFETY: a process handle may be used and closed from any thread.
unsafe impl Send for HelperProcess {}

impl HelperProcess {
    /// Kept open for the whole exchange so the pid cannot be reused.
    fn pid(&self) -> u32 {
        unsafe { GetProcessId(self.0) }
    }

    fn exit_code(&self) -> Option<u32> {
        if unsafe { WaitForSingleObject(self.0, 0) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        (unsafe { GetExitCodeProcess(self.0, &mut code) } != 0).then_some(code)
    }
}

impl Drop for HelperProcess {
    fn drop(&mut self) {
        // Best effort: a non-elevated daemon may not be allowed to terminate
        // the elevated helper; the helper also exits when the pipe closes.
        unsafe {
            TerminateProcess(self.0, 1);
            CloseHandle(self.0);
        }
    }
}

#[derive(Debug)]
enum LaunchError {
    Cancelled,
    Failed(u32),
    MissingProcessHandle,
}

fn shell_execute(
    exe: &Path,
    parameters: &str,
    verb: &str,
    directory: Option<&Path>,
) -> Result<HelperProcess, LaunchError> {
    let verb = wide(verb);
    let file = wide(&exe.to_string_lossy());
    let parameters = wide(parameters);
    let directory = directory.map(|path| wide(&path.to_string_lossy()));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.lpDirectory = directory
        .as_ref()
        .map_or(std::ptr::null(), |path| path.as_ptr());
    info.nShow = SW_HIDE;
    // ShellExecuteExW may load STA shell extensions: use a COM apartment on
    // this blocking thread. S_FALSE (already initialized) also needs the
    // matching CoUninitialize; a failure (for example a different mode) does not.
    let com = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    } >= 0;
    let launched = unsafe { ShellExecuteExW(&mut info) } != 0;
    let error = unsafe { GetLastError() };
    if com {
        unsafe { CoUninitialize() };
    }
    if !launched {
        return Err(if error == ERROR_CANCELLED {
            LaunchError::Cancelled
        } else {
            LaunchError::Failed(error)
        });
    }
    // Without a process handle the helper cannot be identified: fail closed.
    if info.hProcess.is_null() {
        return Err(LaunchError::MissingProcessHandle);
    }
    Ok(HelperProcess(info.hProcess))
}

fn launch_helper(exe: &Path, pipe_name: &str) -> Result<HelperProcess, LaunchError> {
    shell_execute(
        exe,
        &format!("{HELPER_SUBCOMMAND} --pipe {pipe_name}"),
        "runas",
        None,
    )
}

// ---------------------------------------------------------------------------
// Daemon side.
// ---------------------------------------------------------------------------

pub(crate) struct WindowsApprover {
    timeout: Duration,
    helper: Option<PathBuf>,
    diagnostics: ApprovalDiagnostics,
}

impl WindowsApprover {
    pub(crate) fn new(
        timeout: Duration,
        helper: Option<PathBuf>,
        diagnostics: ApprovalDiagnostics,
    ) -> Self {
        Self {
            timeout,
            helper,
            diagnostics,
        }
    }

    async fn run(&self, prompt: &ApprovalPrompt) -> ApprovalOutcome {
        let path = match check_prompt_path(prompt.policy.prompt, &read_system_facts()) {
            Ok(path) => path,
            Err(reason) => {
                let reason = match reason {
                    Unmet::DaemonElevated => "daemon_elevated",
                    Unmet::UacDisabled => "uac_disabled",
                    Unmet::AdminConsentOff => "admin_consent_off",
                    Unmet::UserConsentDenied => "user_consent_denied",
                    Unmet::NoInteractiveSession => "no_interactive_session",
                };
                let backend = match prompt.policy.prompt {
                    ApprovalPromptLevel::Dialog => "dialog",
                    ApprovalPromptLevel::Uac => "helper",
                };
                self.diagnostics
                    .record(&format!("approval {backend}: unavailable reason={reason}"));
                return ApprovalOutcome::Unavailable;
            }
        };
        match path {
            PromptPath::Dialog => self.run_dialog(prompt).await,
            PromptPath::Uac => self.run_uac(prompt).await,
        }
    }

    async fn run_dialog(&self, prompt: &ApprovalPrompt) -> ApprovalOutcome {
        let message = build_prompt_message("", prompt);
        run_dialog_with(
            self.timeout,
            message,
            self.diagnostics.clone(),
            show_message_box,
        )
        .await
    }

    async fn run_uac(&self, prompt: &ApprovalPrompt) -> ApprovalOutcome {
        let deadline = Instant::now() + self.timeout;
        let dialog_message = build_prompt_message("", prompt);
        let diagnostics = self.diagnostics.clone();
        run_uac_flow(
            deadline,
            move |deadline| {
                run_dialog_until(deadline, dialog_message, diagnostics, |message| {
                    show_message_box_with_uac_notice(message, true)
                })
            },
            |deadline| self.run_uac_helper(prompt, deadline),
        )
        .await
    }

    async fn run_uac_helper(&self, prompt: &ApprovalPrompt, deadline: Instant) -> ApprovalOutcome {
        if Instant::now() >= deadline {
            return ApprovalOutcome::TimedOut;
        }
        let Some(exe) = helper_exe(self.helper.as_deref(), std::env::current_exe().ok()) else {
            self.diagnostics
                .record("approval helper: unavailable reason=helper_path_unavailable");
            return ApprovalOutcome::Unavailable;
        };
        let expected = canonical_text(&exe.to_string_lossy());
        let (Some(name_part), Some(nonce)) = (random_hex(), random_hex()) else {
            self.diagnostics
                .record("approval helper: unavailable reason=random_generation_failed");
            return ApprovalOutcome::Unavailable;
        };
        let pipe_name = format!("{PIPE_PREFIX}{name_part}");
        let server = match create_approval_pipe(&pipe_name) {
            Ok(server) => server,
            Err(error) => {
                self.diagnostics.record(&format!(
                    "approval helper: pipe_create_failed code={}",
                    error.raw_os_error().unwrap_or(0)
                ));
                return ApprovalOutcome::Unavailable;
            }
        };
        let message = build_prompt_message(&nonce, prompt);
        if Instant::now() >= deadline {
            return ApprovalOutcome::TimedOut;
        }

        let mut launch = tokio::task::spawn_blocking({
            let exe = exe.clone();
            let pipe_name = pipe_name.clone();
            move || launch_helper(&exe, &pipe_name)
        });
        let (pid_tx, pid_rx) = tokio::sync::watch::channel::<Option<u32>>(None);
        // Held until the exchange ends so the launched pid stays ours.
        let mut helper: Option<HelperProcess> = None;
        let mut launched = false;
        let progress = std::sync::Arc::new(ExchangeProgress::default());
        let exchange = run_exchange(
            server,
            expected,
            pid_rx,
            nonce,
            message,
            ExchangeTracking {
                diagnostics: self.diagnostics.clone(),
                progress: progress.clone(),
            },
            pipe_peer_info,
        );
        tokio::pin!(exchange);
        let result = tokio::time::timeout_at(deadline, async {
            loop {
                tokio::select! {
                    result = &mut launch, if !launched => {
                        launched = true;
                        match result {
                            Ok(Ok(process)) => {
                                let pid = process.pid();
                                if pid == 0 {
                                    self.diagnostics.record("approval helper: launch_failed reason=process_id_unavailable");
                                    return ApprovalOutcome::Unavailable;
                                }
                                let _ = pid_tx.send(Some(pid));
                                helper = Some(process);
                            }
                            Ok(Err(error @ LaunchError::Cancelled)) => {
                                self.diagnostics.record("approval helper: launch_cancelled code=1223");
                                return launch_error_outcome(&error);
                            }
                            Ok(Err(error @ LaunchError::Failed(code))) => {
                                self.diagnostics.record(&format!("approval helper: launch_failed code={code}"));
                                return launch_error_outcome(&error);
                            }
                            Ok(Err(error @ LaunchError::MissingProcessHandle)) => {
                                self.diagnostics.record("approval helper: launch_failed reason=process_handle_unavailable");
                                return launch_error_outcome(&error);
                            }
                            Err(_) => {
                                self.diagnostics.record("approval helper: launch_failed reason=launch_task_failed");
                                return ApprovalOutcome::Unavailable;
                            }
                        }
                    }
                    outcome = &mut exchange => return outcome,
                }
            }
        })
        .await;
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(_) => {
                self.log_timeout(progress.state(), helper.as_ref());
                ApprovalOutcome::TimedOut
            }
        };
        drop(helper);
        outcome
    }

    fn log_timeout(&self, progress: u8, helper: Option<&HelperProcess>) {
        if progress == ExchangeProgress::NO_CONNECTION {
            if let Some(code) = helper.and_then(HelperProcess::exit_code) {
                self.diagnostics.record(&format!(
                    "approval helper: exited_before_connection code={code}"
                ));
            } else {
                self.diagnostics
                    .record("approval helper: no_helper_connection");
            }
        } else if progress == ExchangeProgress::CONNECTED {
            self.diagnostics
                .record("approval helper: no_verified_helper_connection");
        } else {
            self.diagnostics
                .record("approval helper: helper_connected_without_answer");
        }
    }
}

fn launch_error_outcome(error: &LaunchError) -> ApprovalOutcome {
    match error {
        LaunchError::Cancelled => ApprovalOutcome::Deny,
        LaunchError::Failed(_) | LaunchError::MissingProcessHandle => ApprovalOutcome::Unavailable,
    }
}

async fn run_uac_flow<D, DialogFuture, H, HelperFuture>(
    deadline: Instant,
    show_dialog: D,
    run_helper: H,
) -> ApprovalOutcome
where
    D: FnOnce(Instant) -> DialogFuture,
    DialogFuture: std::future::Future<Output = ApprovalOutcome>,
    H: FnOnce(Instant) -> HelperFuture,
    HelperFuture: std::future::Future<Output = ApprovalOutcome>,
{
    if Instant::now() >= deadline {
        return ApprovalOutcome::TimedOut;
    }
    let dialog = show_dialog(deadline).await;
    if dialog != ApprovalOutcome::Allow {
        return dialog;
    }
    if Instant::now() >= deadline {
        return ApprovalOutcome::TimedOut;
    }
    run_helper(deadline).await
}

fn dialog_result(choice: i32, expired: bool) -> ApprovalOutcome {
    if expired {
        ApprovalOutcome::TimedOut
    } else if choice == IDYES {
        ApprovalOutcome::Allow
    } else {
        // The No button and closing the MessageBox both fail closed.
        ApprovalOutcome::Deny
    }
}

const DIALOG_CLOSE_RETRIES: usize = 10;

async fn run_dialog_with<F>(
    timeout: Duration,
    message: PromptMessage,
    diagnostics: ApprovalDiagnostics,
    show: F,
) -> ApprovalOutcome
where
    F: FnOnce(&PromptMessage) -> i32 + Send + 'static,
{
    run_dialog_task(timeout, None, message, diagnostics, show).await
}

async fn run_dialog_until<F>(
    deadline: Instant,
    message: PromptMessage,
    diagnostics: ApprovalDiagnostics,
    show: F,
) -> ApprovalOutcome
where
    F: FnOnce(&PromptMessage) -> i32 + Send + 'static,
{
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return ApprovalOutcome::TimedOut;
    }
    run_dialog_task(timeout, Some(deadline), message, diagnostics, show).await
}

async fn run_dialog_task<F>(
    timeout: Duration,
    deadline: Option<Instant>,
    message: PromptMessage,
    diagnostics: ApprovalDiagnostics,
    show: F,
) -> ApprovalOutcome
where
    F: FnOnce(&PromptMessage) -> i32 + Send + 'static,
{
    let state = std::sync::Arc::new(DialogThreadState {
        diagnostics,
        ..DialogThreadState::default()
    });
    let mut guard = DialogThreadGuard::new(state.clone());
    let worker_state = state.clone();
    let worker_deadline = std::time::Instant::now() + timeout;
    let task = tokio::task::spawn_blocking(move || {
        let _finished = DialogThreadFinished(worker_state.clone());
        {
            let _lifecycle = worker_state
                .thread_lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            worker_state.thread_id.store(
                unsafe { GetCurrentThreadId() },
                std::sync::atomic::Ordering::SeqCst,
            );
        }
        if worker_state
            .cancelled
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return ApprovalOutcome::TimedOut;
        }
        let choice = show(&message);
        let expired = worker_state
            .cancelled
            .load(std::sync::atomic::Ordering::SeqCst)
            || std::time::Instant::now() >= worker_deadline;
        dialog_result(choice, expired)
    });
    let result = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, task).await,
        None => tokio::time::timeout(timeout, task).await,
    };
    match result {
        Ok(Ok(outcome)) => {
            guard.disarm();
            outcome
        }
        Ok(Err(_)) => {
            guard.cancel();
            ApprovalOutcome::Unavailable
        }
        Err(_) => {
            guard.cancel();
            ApprovalOutcome::TimedOut
        }
    }
}

#[derive(Default)]
struct DialogThreadState {
    cancelled: std::sync::atomic::AtomicBool,
    finished: std::sync::atomic::AtomicBool,
    thread_id: std::sync::atomic::AtomicU32,
    thread_lifecycle: std::sync::Mutex<()>,
    diagnostics: ApprovalDiagnostics,
}

struct DialogThreadFinished(std::sync::Arc<DialogThreadState>);

impl Drop for DialogThreadFinished {
    fn drop(&mut self) {
        // Serialize the final thread-id clear with close-dialog enumeration.
        // A blocking thread can be reused as soon as this closure returns.
        let _lifecycle = self
            .0
            .thread_lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.0
            .thread_id
            .store(0, std::sync::atomic::Ordering::SeqCst);
        self.0
            .finished
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

struct DialogThreadGuard {
    state: std::sync::Arc<DialogThreadState>,
    armed: bool,
}

impl DialogThreadGuard {
    fn new(state: std::sync::Arc<DialogThreadState>) -> Self {
        Self { state, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn cancel(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        self.state
            .cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let state = self.state.clone();
        let spawn = std::thread::Builder::new()
            .name("credinject-dialog-close".into())
            .spawn(move || {
                for attempt in 0..DIALOG_CLOSE_RETRIES {
                    let lifecycle = state
                        .thread_lifecycle
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if state.finished.load(std::sync::atomic::Ordering::SeqCst) {
                        return;
                    }
                    close_dialog_thread(state.thread_id.load(std::sync::atomic::Ordering::SeqCst));
                    drop(lifecycle);
                    if attempt + 1 < DIALOG_CLOSE_RETRIES {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                if !state.finished.load(std::sync::atomic::Ordering::SeqCst) {
                    state
                        .diagnostics
                        .record("approval dialog: close_failed code=dialog_thread_still_running");
                }
            });
        if spawn.is_err() {
            self.state
                .diagnostics
                .record("approval dialog: close_failed code=close_worker_unavailable");
        }
    }
}

impl Drop for DialogThreadGuard {
    fn drop(&mut self) {
        self.cancel();
    }
}

unsafe extern "system" fn close_dialog_window(
    window: HWND,
    _parameter: LPARAM,
) -> windows_sys::core::BOOL {
    unsafe {
        let _ = PostMessageW(window, WM_COMMAND, IDNO as usize, 0);
        1
    }
}

fn close_dialog_thread(thread_id: u32) {
    if thread_id != 0 {
        unsafe { EnumThreadWindows(thread_id, Some(close_dialog_window), 0) };
    }
}

#[derive(Default)]
struct ExchangeProgress(std::sync::atomic::AtomicU8);

impl ExchangeProgress {
    const NO_CONNECTION: u8 = 0;
    const CONNECTED: u8 = 1;
    const VERIFIED: u8 = 2;

    fn state(&self) -> u8 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn set(&self, state: u8) {
        self.0.store(state, std::sync::atomic::Ordering::SeqCst);
    }
}

struct ExchangeTracking {
    diagnostics: ApprovalDiagnostics,
    progress: std::sync::Arc<ExchangeProgress>,
}

#[async_trait]
impl Approver for WindowsApprover {
    async fn ask(&self, prompt: &ApprovalPrompt) -> ApprovalOutcome {
        self.run(prompt).await
    }
}

/// Accepts one verified client on `server` and runs the exchange. `lookup`
/// identifies the connected client.
async fn run_exchange<F>(
    mut server: NamedPipeServer,
    expected_image: String,
    mut launched_pid: tokio::sync::watch::Receiver<Option<u32>>,
    nonce: String,
    message: PromptMessage,
    tracking: ExchangeTracking,
    mut lookup: F,
) -> ApprovalOutcome
where
    F: FnMut(HANDLE) -> PeerLookup,
{
    use std::os::windows::io::AsRawHandle;
    let mut exchange = loop {
        if let Err(error) = server.connect().await {
            tracking.diagnostics.record(&format!(
                "approval helper: pipe_connect_failed code={}",
                error.raw_os_error().unwrap_or(0)
            ));
            return ApprovalOutcome::Unavailable;
        }
        tracking.progress.set(ExchangeProgress::CONNECTED);
        // The launch result may arrive after the helper already connected.
        let pid = loop {
            if let Some(pid) = *launched_pid.borrow() {
                break pid;
            }
            if launched_pid.changed().await.is_err() {
                tracking
                    .diagnostics
                    .record("approval helper: launch_result_unavailable");
                return ApprovalOutcome::Unavailable;
            }
        };
        match lookup(server.as_raw_handle() as HANDLE) {
            PeerLookup::Abort(reason, code) => {
                if let Some(code) = code {
                    tracking.diagnostics.record(&format!(
                        "approval helper: peer_lookup_aborted reason={} code={code}",
                        reason.as_str()
                    ));
                } else {
                    tracking.diagnostics.record(&format!(
                        "approval helper: peer_lookup_aborted reason={}",
                        reason.as_str()
                    ));
                }
                return ApprovalOutcome::Unavailable;
            }
            PeerLookup::Peer(peer) => {
                let verifier = ExpectedPeer::new(pid, &expected_image);
                if let Some(reason) = verifier.rejection_reason(&peer) {
                    tracking.diagnostics.record(&format!(
                        "approval helper: peer_rejected reason={}",
                        reason.as_str()
                    ));
                } else if let Some(exchange) = Exchange::begin(&verifier, &peer, &nonce) {
                    tracking.progress.set(ExchangeProgress::VERIFIED);
                    break exchange;
                }
            }
            PeerLookup::Reject(reason, code) => {
                if let Some(code) = code {
                    tracking.diagnostics.record(&format!(
                        "approval helper: peer_rejected reason={} code={code}",
                        reason.as_str()
                    ));
                } else {
                    tracking.diagnostics.record(&format!(
                        "approval helper: peer_rejected reason={}",
                        reason.as_str()
                    ));
                }
            }
        }
        // Wrong peer: drop it and keep waiting (not a Deny).
        if let Err(error) = server.disconnect() {
            tracking.diagnostics.record(&format!(
                "approval helper: peer_disconnect_failed code={}",
                error.raw_os_error().unwrap_or(0)
            ));
        }
    };
    let mut line = match serde_json::to_vec(&message) {
        Ok(line) => line,
        Err(_) => {
            tracking
                .diagnostics
                .record("approval helper: prompt_serialize_failed");
            return ApprovalOutcome::Unavailable;
        }
    };
    line.push(b'\n');
    if let Err(error) = server.write_all(&line).await {
        tracking.diagnostics.record(&format!(
            "approval helper: prompt_write_failed code={}",
            error.raw_os_error().unwrap_or(0)
        ));
        return ApprovalOutcome::Deny;
    }
    let (reader, _writer) = tokio::io::split(server);
    let mut reader = tokio::io::BufReader::new(reader);
    loop {
        let mut buffer = Vec::new();
        let read = (&mut reader)
            .take(MAX_MESSAGE + 1)
            .read_until(b'\n', &mut buffer)
            .await;
        match read {
            Ok(0) => {
                tracking
                    .diagnostics
                    .record("approval helper: helper_disconnected_without_answer");
                return ApprovalOutcome::Deny;
            }
            Err(error) => {
                tracking.diagnostics.record(&format!(
                    "approval helper: helper_read_failed code={}",
                    error.raw_os_error().unwrap_or(0)
                ));
                return ApprovalOutcome::Deny;
            }
            Ok(_) if buffer.len() as u64 > MAX_MESSAGE => {
                tracking
                    .diagnostics
                    .record("approval helper: helper_protocol_rejected reason=oversize_answer");
                return ApprovalOutcome::Unavailable;
            }
            Ok(_) => {}
        }
        if let Ok(failure) = serde_json::from_slice::<HelperFailureMessage>(&buffer) {
            tracking.diagnostics.record(&format!(
                "approval helper: helper_reported_failure reason={}",
                failure.helper_failure.as_str()
            ));
            return ApprovalOutcome::Unavailable;
        }
        if let Ok(state) = serde_json::from_slice::<HelperStateMessage>(&buffer) {
            match state.helper_state {
                HelperStateCode::ReadyToAllow => tracking
                    .diagnostics
                    .record("approval helper: helper_state=ready_to_allow"),
            }
            continue;
        }
        let Ok(answer) = serde_json::from_slice::<AnswerMessage>(&buffer) else {
            tracking
                .diagnostics
                .record("approval helper: helper_protocol_rejected reason=invalid_answer");
            continue;
        };
        if answer
            .nonce
            .as_bytes()
            .ct_eq(exchange.nonce.as_bytes())
            .unwrap_u8()
            == 0
        {
            tracking
                .diagnostics
                .record("approval helper: helper_protocol_rejected reason=nonce_mismatch");
        }
        if let Some(outcome) = exchange.on_answer(&answer) {
            return outcome;
        }
    }
}

// ---------------------------------------------------------------------------
// Helper side (runs elevated; ignores environment; no file IO).
// ---------------------------------------------------------------------------

/// `Some(exit_code)` when this process was started as the approval helper.
pub(crate) fn helper_entry(args: impl IntoIterator<Item = OsString>) -> Option<i32> {
    let args: Vec<String> = args
        .into_iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let parsed = parse_helper_args(&args)?;
    Some(match parsed {
        Ok(pipe) => run_helper(&pipe),
        Err(()) => 2,
    })
}

fn run_helper(pipe: &str) -> i32 {
    run_helper_with(pipe, true)
}

fn run_helper_with(pipe: &str, watch_pipe: bool) -> i32 {
    use std::os::windows::fs::OpenOptionsExt;
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION_FLAG | SECURITY_SQOS_PRESENT_FLAG)
        .open(pipe)
    else {
        return 1;
    };
    let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let code = helper_exchange_with(&file, &finished, watch_pipe);
    // The watcher thread holds a raw copy of the pipe handle, so the handle is
    // never closed: the process exits right after this returns.
    if watch_pipe {
        std::mem::forget(file);
    }
    if finished.swap(true, std::sync::atomic::Ordering::SeqCst) {
        // The watcher already claimed the single exit path (pipe closed).
        loop {
            std::thread::park();
        }
    }
    code
}

fn report_helper_failure(file: &std::fs::File, code: HelperFailureCode) {
    let mut pipe = file;
    let _ = pipe
        .write_all(&helper_failure_message(code))
        .and_then(|_| pipe.flush());
}

fn show_message_box(message: &PromptMessage) -> i32 {
    show_message_box_with_uac_notice(message, false)
}

fn show_message_box_with_uac_notice(message: &PromptMessage, uac_followup: bool) -> i32 {
    let text = wide(&dialog_text(message, uac_followup));
    let title = wide("CredInject approval request");
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND,
        )
    }
}

fn helper_exchange_with(
    file: &std::fs::File,
    finished: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    watch_pipe: bool,
) -> i32 {
    use std::os::windows::io::AsRawHandle;
    let handle = file.as_raw_handle() as HANDLE;
    // The server must be the daemon's own exe image, not another process
    // that happened to create a pipe with this name.
    let mut server_pid = 0u32;
    let Some(own) = std::env::current_exe()
        .ok()
        .map(|path| canonical_text(&path.to_string_lossy()))
    else {
        report_helper_failure(file, HelperFailureCode::OwnImageUnavailable);
        return 1;
    };
    if unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) } == 0 || server_pid == 0 {
        report_helper_failure(file, HelperFailureCode::ServerPidUnavailable);
        return 1;
    }
    let server = match process_image(server_pid) {
        Ok(ImageRead::Path(server)) => server,
        Ok(ImageRead::Unreadable) | Err(_) => {
            report_helper_failure(file, HelperFailureCode::ServerImageUnavailable);
            return 1;
        }
    };
    if normalize_image(&own) != normalize_image(&server) {
        report_helper_failure(file, HelperFailureCode::ServerImageMismatch);
        return 1;
    }

    let mut reader = BufReader::new(file);
    let mut line = String::new();
    if reader
        .by_ref()
        .take(MAX_MESSAGE)
        .read_line(&mut line)
        .unwrap_or(0)
        == 0
    {
        report_helper_failure(file, HelperFailureCode::PromptReadFailed);
        return 1;
    }
    let Ok(message) = serde_json::from_str::<PromptMessage>(&line) else {
        report_helper_failure(file, HelperFailureCode::PromptMalformed);
        return 1;
    };

    // Exit as soon as the daemon closes the pipe (timeout or cancellation).
    // `finished` makes this and the normal return a single exit path.
    if watch_pipe {
        let watched = handle as usize;
        let claim = finished.clone();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            loop {
                std::thread::sleep(Duration::from_millis(250));
                let mut available = 0u32;
                let ok = unsafe {
                    PeekNamedPipe(
                        watched as HANDLE,
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        &mut available,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || started.elapsed() > Duration::from_secs(130) {
                    if !claim.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        std::process::exit(0);
                    }
                    return;
                }
            }
        });
    }

    let mut status_writer = file;
    if status_writer
        .write_all(&helper_state_message(HelperStateCode::ReadyToAllow))
        .and_then(|_| status_writer.flush())
        .is_err()
    {
        report_helper_failure(file, HelperFailureCode::ReadyStatusWriteFailed);
        return 1;
    }
    let answer = AnswerMessage {
        nonce: message.nonce,
        decision: "allow".to_owned(),
    };
    let Ok(mut bytes) = serde_json::to_vec(&answer) else {
        report_helper_failure(file, HelperFailureCode::AnswerSerializeFailed);
        return 1;
    };
    bytes.push(b'\n');
    let mut writer = file;
    if writer
        .write_all(&bytes)
        .and_then(|_| writer.flush())
        .is_err()
    {
        report_helper_failure(file, HelperFailureCode::AnswerWriteFailed);
        return 1;
    }
    0
}

