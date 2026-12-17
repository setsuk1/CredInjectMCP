use crate::model::{ApprovalMode, ApprovalPolicy};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    error::Error,
    fmt,
    fs::{File, TryLockError},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{Semaphore, watch},
    time::Instant,
};
use uuid::Uuid;

pub(crate) type ApprovalDiagnosticSink = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone, Default)]
pub(crate) struct ApprovalDiagnostics {
    sink: Arc<StdMutex<Option<ApprovalDiagnosticSink>>>,
}

impl ApprovalDiagnostics {
    pub(crate) fn set_sink(&self, sink: ApprovalDiagnosticSink) {
        if let Ok(mut current) = self.sink.lock() {
            *current = Some(sink);
        }
    }

    // Only the Windows approver reports helper diagnostics today.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn record(&self, message: &str) {
        let sink = self.sink.lock().ok().and_then(|current| current.clone());
        if let Some(sink) = sink {
            sink(message);
        } else {
            eprintln!("level=WARN {message}");
        }
    }
}

#[allow(dead_code)]
#[path = "approval_linux.rs"]
mod approval_linux;

const MAX_QUEUED: usize = 4;
const DENY_COOLDOWN: Duration = Duration::from_secs(60);
/// Longest wait for a cross-process file lock (queue wait and state lock).
const LOCK_WAIT: Duration = Duration::from_secs(35);
const LOCK_POLL: Duration = Duration::from_millis(50);
const PROMPT_LOCK_FILE: &str = "approval-prompt.lock";
const STATE_LOCK_FILE: &str = "approval.lock";
const STATE_FILE: &str = "approval-state.json";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum ApprovalOp {
    HttpRequest,
    WriteCredentialFile,
    RunCommand,
    UpdateCredential,
    UpdateMetadata,
    Delete,
    CliExpand,
    Lend,
    Transfer,
    WindowAny,
}

impl ApprovalOp {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::HttpRequest => "http_request",
            Self::WriteCredentialFile => "write_credential_file",
            Self::RunCommand => "run_command",
            Self::UpdateCredential => "update_credential",
            Self::UpdateMetadata => "update_metadata",
            Self::Delete => "delete",
            Self::CliExpand => "cli_expand",
            Self::Lend => "lend",
            Self::Transfer => "transfer",
            Self::WindowAny => "any_operation",
        }
    }
}

// credential_id is read only by some platform prompts.
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub(crate) struct ApprovalPrompt {
    pub principal: String,
    pub credential_id: Uuid,
    pub credential_name: String,
    pub operation: ApprovalOp,
    pub target: String,
    pub policy: ApprovalPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApprovalOutcome {
    Allow,
    Deny,
    Unavailable,
    TimedOut,
}

#[async_trait]
pub(crate) trait Approver: Send + Sync {
    async fn ask(&self, prompt: &ApprovalPrompt) -> ApprovalOutcome;
}

#[cfg_attr(all(any(windows, target_os = "linux"), not(test)), allow(dead_code))]
struct UnavailableApprover;

#[async_trait]
impl Approver for UnavailableApprover {
    async fn ask(&self, _prompt: &ApprovalPrompt) -> ApprovalOutcome {
        ApprovalOutcome::Unavailable
    }
}

/// Platform prompt backend.
/// `helper` is the optional trusted-config `approval.helper` path override.
#[cfg(not(test))]
fn platform_approver(
    _timeout_seconds: u64,
    _helper: Option<PathBuf>,
    diagnostics: ApprovalDiagnostics,
) -> Arc<dyn Approver> {
    #[cfg(windows)]
    {
        Arc::new(crate::approval_windows::WindowsApprover::new(
            Duration::from_secs(_timeout_seconds),
            _helper,
            diagnostics,
        ))
    }
    #[cfg(all(not(windows), target_os = "linux"))]
    {
        let _ = diagnostics;
        Arc::new(match _helper {
            Some(path) => approval_linux::LinuxApprover::with_helper(path),
            None => approval_linux::LinuxApprover::new(),
        })
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = diagnostics;
        Arc::new(UnavailableApprover)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ApprovalKey {
    principal: String,
    credential_id: Uuid,
}

#[derive(Clone)]
struct WindowGrant {
    expires: Instant,
    policy: ApprovalPolicy,
    epoch: u64,
}

#[derive(Clone, Copy, Debug)]
enum Decision {
    Allow,
    Deny,
    Unavailable,
    TimedOut,
    QueueFull,
    RecentDeny,
}

impl Decision {
    fn error(self) -> Option<ApprovalError> {
        match self {
            Self::Allow => None,
            Self::Deny => Some(ApprovalError::Denied),
            Self::Unavailable => Some(ApprovalError::Unavailable),
            Self::TimedOut => Some(ApprovalError::TimedOut),
            Self::QueueFull => Some(ApprovalError::QueueFull),
            Self::RecentDeny => Some(ApprovalError::RecentDeny),
        }
    }
}

struct PendingPrompt {
    id: Uuid,
    result: watch::Receiver<Option<Decision>>,
    policy: ApprovalPolicy,
    epoch: u64,
}

#[derive(Default)]
struct GateState {
    windows: HashMap<ApprovalKey, WindowGrant>,
    denied_until: HashMap<ApprovalKey, Instant>,
    pending: HashMap<ApprovalKey, PendingPrompt>,
    queued: usize,
    generation: u64,
}

struct GateInner {
    state: StdMutex<GateState>,
    prompt_slots: Arc<Semaphore>,
    shared: Option<SharedGate>,
    approver: StdMutex<Arc<dyn Approver>>,
    diagnostics: ApprovalDiagnostics,
    timeout: Duration,
}

pub(crate) struct ApprovalGate {
    inner: Arc<GateInner>,
}

impl ApprovalGate {
    pub(crate) fn new(timeout_seconds: u64, helper: Option<PathBuf>) -> Self {
        let diagnostics = ApprovalDiagnostics::default();
        let approver = {
            #[cfg(not(test))]
            {
                platform_approver(timeout_seconds, helper, diagnostics.clone())
            }
        };
        Self {
            inner: Arc::new(GateInner {
                state: StdMutex::new(GateState::default()),
                prompt_slots: Arc::new(Semaphore::new(1)),
                shared: None,
                approver: StdMutex::new(approver),
                diagnostics,
                timeout: Duration::from_secs(timeout_seconds),
            }),
        }
    }

    /// Gate whose windows, denial cooldown and cleared generations live in a
    /// store shared with other processes, and whose prompt serialization and
    /// queue use OS file locks in `dir` (`approval-prompt.lock`,
    /// `approval-queue-0..3.lock`). Without this the gate is process-local.
    #[allow(dead_code)]
    pub(crate) fn with_shared_state(
        timeout_seconds: u64,
        helper: Option<PathBuf>,
        dir: PathBuf,
        store: Arc<dyn ApprovalStateStore>,
    ) -> Self {
        let mut gate = Self::new(timeout_seconds, helper);
        let inner = Arc::get_mut(&mut gate.inner).expect("fresh gate is unshared");
        inner.shared = Some(SharedGate { dir, store });
        gate
    }

    pub(crate) fn set_diagnostic_sink(&self, sink: ApprovalDiagnosticSink) {
        self.inner.diagnostics.set_sink(sink);
    }


    /// One deadline covers queue wait, prompt and every re-ask of a request.
    pub(crate) fn new_deadline(&self) -> Instant {
        Instant::now() + self.inner.timeout
    }


    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn require_until(
        &self,
        deadline: Instant,
        principal: &str,
        credential_id: Uuid,
        credential_name: &str,
        policy: Option<&ApprovalPolicy>,
        operation: ApprovalOp,
        target: &str,
        epoch: u64,
    ) -> Result<Option<ApprovalTicket>, ApprovalError> {
        self.require_until_with_mode(
            deadline,
            principal,
            credential_id,
            credential_name,
            policy,
            operation,
            target,
            epoch,
            false,
        )
        .await
    }

    /// Always ask, ignoring approval windows and a recent-denial cooldown.
    /// Used for destructive owner confirmations that must be shown every time.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn confirm_until(
        &self,
        deadline: Instant,
        principal: &str,
        credential_id: Uuid,
        credential_name: &str,
        policy: Option<&ApprovalPolicy>,
        operation: ApprovalOp,
        target: &str,
        epoch: u64,
    ) -> Result<Option<ApprovalTicket>, ApprovalError> {
        self.require_until_with_mode(
            deadline,
            principal,
            credential_id,
            credential_name,
            policy,
            operation,
            target,
            epoch,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn require_until_with_mode(
        &self,
        deadline: Instant,
        principal: &str,
        credential_id: Uuid,
        credential_name: &str,
        policy: Option<&ApprovalPolicy>,
        operation: ApprovalOp,
        target: &str,
        epoch: u64,
        always_prompt: bool,
    ) -> Result<Option<ApprovalTicket>, ApprovalError> {
        let Some(policy) = policy.cloned() else {
            return Ok(None);
        };
        if Instant::now() >= deadline {
            return Err(ApprovalError::TimedOut);
        }
        let key = ApprovalKey {
            principal: principal.to_owned(),
            credential_id,
        };

        let mut leader_flight = None;
        let mut waiter = None;
        let mut shared_generation = 0;
        if let Some(shared) = &self.inner.shared {
            let snapshot = shared
                .snapshot(&key, &policy, epoch)
                .map_err(|_| ApprovalError::Unavailable)?;
            shared_generation = snapshot.generation;
            if !always_prompt {
                match snapshot.cached {
                    Cached::Miss => {}
                    Cached::RecentDeny => return Err(ApprovalError::RecentDeny),
                    Cached::Allow => {
                        return Ok(Some(ApprovalTicket::new(
                            principal,
                            credential_id,
                            operation,
                            policy,
                            epoch,
                        )));
                    }
                }
            }
        }
        let local_cache = self.inner.shared.is_none();
        let generation;
        {
            let mut state = self.inner.state.lock().expect("approval state lock");
            generation = state.generation;
            let now = Instant::now();
            state.windows.retain(|_, grant| grant.expires > now);
            state.denied_until.retain(|_, expires| *expires > now);

            if local_cache
                && !always_prompt
                && state
                    .denied_until
                    .get(&key)
                    .is_some_and(|expires| *expires > now)
            {
                return Err(ApprovalError::RecentDeny);
            }
            if local_cache
                && !always_prompt
                && state.windows.get(&key).is_some_and(|grant| {
                    grant.policy == policy && grant.epoch == epoch && grant.expires > now
                })
            {
                return Ok(Some(ApprovalTicket::new(
                    principal,
                    credential_id,
                    operation,
                    policy,
                    epoch,
                )));
            }

            if !always_prompt && matches!(policy.mode, ApprovalMode::Window) {
                if let Some(pending) = state.pending.get(&key) {
                    if pending.policy == policy && pending.epoch == epoch {
                        waiter = Some((pending.result.clone(), true));
                    } else {
                        waiter = Some((pending.result.clone(), false));
                    }
                } else {
                    let (sender, receiver) = watch::channel::<Option<Decision>>(None);
                    let id = Uuid::new_v4();
                    state.pending.insert(
                        key.clone(),
                        PendingPrompt {
                            id,
                            result: receiver,
                            policy: policy.clone(),
                            epoch,
                        },
                    );
                    leader_flight = Some((id, sender));
                }
            }
        }

        if let Some((mut result, matching_flight)) = waiter {
            loop {
                if Instant::now() >= deadline {
                    return Err(ApprovalError::TimedOut);
                }
                let decision = *result.borrow();
                if let Some(decision) = decision {
                    if !matching_flight {
                        return Box::pin(self.require_until_with_mode(
                            deadline,
                            principal,
                            credential_id,
                            credential_name,
                            Some(&policy),
                            operation,
                            target,
                            epoch,
                            always_prompt,
                        ))
                        .await;
                    }
                    if let Some(error) = decision.error() {
                        return Err(error);
                    }
                    return Ok(Some(ApprovalTicket::new(
                        principal,
                        credential_id,
                        operation,
                        policy,
                        epoch,
                    )));
                }
                match tokio::time::timeout_at(deadline, result.changed()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return Err(ApprovalError::Unavailable),
                    Err(_) => return Err(ApprovalError::TimedOut),
                }
            }
        }

        let (flight_id, flight_sender) = leader_flight
            .unwrap_or_else(|| (Uuid::nil(), watch::channel::<Option<Decision>>(None).0));
        let mut flight_guard = if flight_id.is_nil() {
            None
        } else {
            Some(FlightGuard::new(
                self.inner.clone(),
                key.clone(),
                flight_id,
                flight_sender.clone(),
            ))
        };
        let slot = match tokio::time::timeout_at(deadline, self.reserve_prompt_slot(deadline)).await
        {
            Ok(Ok(slot)) => slot,
            Ok(Err(error)) => {
                if !flight_id.is_nil() {
                    let decision = match error {
                        ApprovalError::QueueFull => Decision::QueueFull,
                        ApprovalError::TimedOut => Decision::TimedOut,
                        _ => Decision::Unavailable,
                    };
                    self.finish_flight(
                        key.clone(),
                        flight_id,
                        flight_sender.clone(),
                        decision,
                        None,
                        (generation, shared_generation),
                        false,
                    );
                    if let Some(guard) = &mut flight_guard {
                        guard.disarm();
                    }
                }
                return Err(error);
            }
            Err(_) => {
                if !flight_id.is_nil() {
                    self.finish_flight(
                        key.clone(),
                        flight_id,
                        flight_sender.clone(),
                        Decision::TimedOut,
                        None,
                        (generation, shared_generation),
                        false,
                    );
                    if let Some(guard) = &mut flight_guard {
                        guard.disarm();
                    }
                }
                return Err(ApprovalError::TimedOut);
            }
        };

        let prompt = if matches!(policy.mode, ApprovalMode::Window) {
            ApprovalPrompt {
                principal: principal.to_owned(),
                credential_id,
                credential_name: credential_name.to_owned(),
                operation: ApprovalOp::WindowAny,
                target: "any operation on this credential during the approval window".into(),
                policy: policy.clone(),
            }
        } else {
            ApprovalPrompt {
                principal: principal.to_owned(),
                credential_id,
                credential_name: credential_name.to_owned(),
                operation,
                target: target.to_owned(),
                policy: policy.clone(),
            }
        };
        // Another process may have been prompted while this one waited for the
        // machine-wide prompt lock: honour its window or denial, no second prompt.
        let mut precomputed = None;
        if let Some(shared) = &self.inner.shared
            && !always_prompt
        {
            precomputed = match shared.snapshot(&key, &policy, epoch) {
                Ok(snapshot) => match snapshot.cached {
                    Cached::Miss => None,
                    Cached::Allow => Some(Decision::Allow),
                    Cached::RecentDeny => Some(Decision::RecentDeny),
                },
                Err(_) => Some(Decision::Unavailable),
            };
        }
        let (decision, record) = if let Some(decision) = precomputed {
            (decision, false)
        } else {
            let approver = self.inner.approver.lock().expect("approver lock").clone();
            let outcome = match tokio::time::timeout_at(deadline, approver.ask(&prompt)).await {
                Ok(outcome) => outcome,
                Err(_) => ApprovalOutcome::TimedOut,
            };
            let decision = match outcome {
                ApprovalOutcome::Allow => Decision::Allow,
                ApprovalOutcome::Deny => Decision::Deny,
                ApprovalOutcome::Unavailable => Decision::Unavailable,
                ApprovalOutcome::TimedOut => Decision::TimedOut,
            };
            (decision, true)
        };
        drop(slot);
        let grant = (!always_prompt).then_some((&policy, epoch));
        let generations = (generation, shared_generation);
        if !flight_id.is_nil() {
            self.finish_flight(
                key,
                flight_id,
                flight_sender,
                decision,
                grant,
                generations,
                record,
            );
            if let Some(guard) = &mut flight_guard {
                guard.disarm();
            }
        } else {
            self.record_decision(key, decision, grant, generations, record);
        }
        if let Some(error) = decision.error() {
            return Err(error);
        }
        Ok(Some(ApprovalTicket::new(
            principal,
            credential_id,
            operation,
            policy,
            epoch,
        )))
    }

    async fn reserve_prompt_slot(&self, deadline: Instant) -> Result<PromptSlot, ApprovalError> {
        match &self.inner.shared {
            Some(shared) => reserve_shared_slot(&shared.dir, deadline).await,
            None => self.reserve_prompt_slot_async().await,
        }
    }

    async fn reserve_prompt_slot_async(&self) -> Result<PromptSlot, ApprovalError> {
        if let Ok(permit) = self.inner.prompt_slots.clone().try_acquire_owned() {
            return Ok(PromptSlot {
                permit: Some(permit),
                lock: None,
            });
        }
        {
            let mut state = self.inner.state.lock().expect("approval state lock");
            if state.queued >= MAX_QUEUED {
                return Err(ApprovalError::QueueFull);
            }
            state.queued += 1;
        }
        let queued = QueueReservation {
            inner: self.inner.clone(),
            active: true,
        };
        let permit = self
            .inner
            .prompt_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ApprovalError::Unavailable)?;
        drop(queued);
        Ok(PromptSlot {
            permit: Some(permit),
            lock: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_flight(
        &self,
        key: ApprovalKey,
        id: Uuid,
        sender: watch::Sender<Option<Decision>>,
        decision: Decision,
        grant: Option<(&ApprovalPolicy, u64)>,
        generations: (u64, u64),
        record: bool,
    ) {
        let mut record_shared = None;
        {
            let mut state = self.inner.state.lock().expect("approval state lock");
            let current_flight = state
                .pending
                .get(&key)
                .is_some_and(|pending| pending.id == id);
            if current_flight {
                state.pending.remove(&key);
                if record && state.generation == generations.0 {
                    if self.inner.shared.is_some() {
                        record_shared = Some(key.clone());
                    } else {
                        Self::record_decision_in_state(&mut state, key, decision, grant);
                    }
                }
            }
        }
        if let Some(key) = record_shared {
            self.record_shared(key, decision, grant, generations.1);
        }
        let _ = sender.send(Some(decision));
    }

    fn record_decision(
        &self,
        key: ApprovalKey,
        decision: Decision,
        grant: Option<(&ApprovalPolicy, u64)>,
        generations: (u64, u64),
        record: bool,
    ) {
        if !record {
            return;
        }
        if self.inner.shared.is_some() {
            let current = self
                .inner
                .state
                .lock()
                .expect("approval state lock")
                .generation;
            if current == generations.0 {
                self.record_shared(key, decision, grant, generations.1);
            }
            return;
        }
        let mut state = self.inner.state.lock().expect("approval state lock");
        if state.generation == generations.0 {
            Self::record_decision_in_state(&mut state, key, decision, grant);
        }
    }

    /// Persist a decision in the shared store unless the credential was
    /// cleared (in any process) since this request started.
    fn record_shared(
        &self,
        key: ApprovalKey,
        decision: Decision,
        grant: Option<(&ApprovalPolicy, u64)>,
        shared_generation: u64,
    ) {
        let Some(shared) = &self.inner.shared else {
            return;
        };
        let grant = grant.map(|(policy, epoch)| (policy.clone(), epoch));
        let _ = shared.store.update(&mut |state| {
            if state.generation(key.credential_id) != shared_generation {
                return;
            }
            state.record(
                &key,
                decision,
                grant.as_ref().map(|(policy, epoch)| (policy, *epoch)),
                unix_millis(),
            );
        });
    }

    fn record_decision_in_state(
        state: &mut GateState,
        key: ApprovalKey,
        decision: Decision,
        grant: Option<(&ApprovalPolicy, u64)>,
    ) {
        match decision {
            Decision::Allow => {
                if let Some((policy, epoch)) = grant
                    && matches!(policy.mode, ApprovalMode::Window)
                {
                    let minutes = policy.minutes.unwrap_or(1);
                    state.windows.insert(
                        key.clone(),
                        WindowGrant {
                            expires: Instant::now() + Duration::from_secs(u64::from(minutes) * 60),
                            policy: policy.clone(),
                            epoch,
                        },
                    );
                }
                state.denied_until.remove(&key);
            }
            Decision::Deny => {
                state
                    .denied_until
                    .insert(key.clone(), Instant::now() + DENY_COOLDOWN);
                state.windows.remove(&key);
            }
            Decision::Unavailable
            | Decision::TimedOut
            | Decision::QueueFull
            | Decision::RecentDeny => {}
        }
    }

    pub(crate) fn consume(
        &self,
        ticket: ApprovalTicket,
        principal: &str,
        record_id: Uuid,
        policy: Option<&ApprovalPolicy>,
        operation: ApprovalOp,
        epoch: u64,
    ) -> bool {
        self.ticket_matches(&ticket, principal, record_id, policy, operation, epoch)
    }

    pub(crate) fn ticket_matches(
        &self,
        ticket: &ApprovalTicket,
        principal: &str,
        record_id: Uuid,
        policy: Option<&ApprovalPolicy>,
        operation: ApprovalOp,
        epoch: u64,
    ) -> bool {
        ticket.principal == principal
            && ticket.credential_id == record_id
            && ticket.operation == operation
            && ticket.epoch == epoch
            && policy.is_some_and(|current| current == &ticket.policy)
    }

    /// Forget all ephemeral approval state for a credential after it is
    /// removed. Window grants are never useful for a later record with the
    /// same UUID.
    pub(crate) fn clear_credential(
        &self,
        credential_id: Uuid,
    ) -> Result<(), crate::store::StateUnavailableError> {
        if let Ok(mut state) = self.inner.state.lock() {
            state
                .windows
                .retain(|key, _| key.credential_id != credential_id);
            state
                .denied_until
                .retain(|key, _| key.credential_id != credential_id);
            state
                .pending
                .retain(|key, _| key.credential_id != credential_id);
            // Suppress results from prompts already in flight when the record
            // is deleted. The generation is global and bounded; at worst a
            // concurrent prompt for another credential must be shown again.
            state.generation = state.generation.wrapping_add(1);
        }
        if let Some(shared) = &self.inner.shared {
            // Invalidates windows, denials and in-flight prompts in every
            // process sharing this store. Fail closed if the shared store
            // cannot be updated so deletion surfaces a fixed error.
            shared
                .store
                .update(&mut |state| state.clear(credential_id))
                .map_err(|_| crate::store::StateUnavailableError)?;
        }
        Ok(())
    }

}

// Kept private as a helper to make queue reservation cancellation safe.
struct PromptSlot {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    // Held open for its OS lock; the kernel releases it on drop or exit.
    #[allow(dead_code)]
    lock: Option<File>,
}

impl Drop for PromptSlot {
    fn drop(&mut self) {
        self.permit.take();
        self.lock.take();
    }
}

struct QueueReservation {
    inner: Arc<GateInner>,
    active: bool,
}

impl Drop for QueueReservation {
    fn drop(&mut self) {
        if self.active {
            let mut state = self.inner.state.lock().expect("approval state lock");
            state.queued = state.queued.saturating_sub(1);
        }
    }
}

struct FlightGuard {
    inner: Arc<GateInner>,
    key: ApprovalKey,
    id: Uuid,
    sender: watch::Sender<Option<Decision>>,
    active: bool,
}

impl FlightGuard {
    fn new(
        inner: Arc<GateInner>,
        key: ApprovalKey,
        id: Uuid,
        sender: watch::Sender<Option<Decision>>,
    ) -> Self {
        Self {
            inner,
            key,
            id,
            sender,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        if self.active {
            let mut state = self.inner.state.lock().expect("approval state lock");
            if state
                .pending
                .get(&self.key)
                .is_some_and(|pending| pending.id == self.id)
            {
                state.pending.remove(&self.key);
            }
            let _ = self.sender.send(Some(Decision::Unavailable));
        }
    }
}

// ---------------------------------------------------------------------------
// Shared (multi-process) approval state.
// ---------------------------------------------------------------------------

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn window_cap_millis(policy: &ApprovalPolicy) -> u64 {
    u64::from(policy.minutes.unwrap_or(1)) * 60_000
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct SharedWindow {
    principal: String,
    credential_id: Uuid,
    granted_ms: u64,
    expires_ms: u64,
    policy: ApprovalPolicy,
    epoch: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct SharedDenial {
    principal: String,
    credential_id: Uuid,
    denied_ms: u64,
    until_ms: u64,
}

/// Cross-process approval state: windows, the deny cooldown and the
/// per-credential cleared generation. Times are Unix milliseconds and a
/// record counts only while `granted <= now < expires` and its length is no
/// more than the policy minutes (or the 60 s cooldown), so a clock jump
/// cannot extend a window. There is no boot-ID binding.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct SharedApprovalState {
    #[serde(default)]
    windows: Vec<SharedWindow>,
    #[serde(default)]
    denied: Vec<SharedDenial>,
    #[serde(default)]
    cleared_generation: HashMap<Uuid, u64>,
}

#[allow(dead_code)]
impl SharedApprovalState {
    fn window_live(window: &SharedWindow, now: u64) -> bool {
        window.granted_ms <= now
            && now < window.expires_ms
            && window.expires_ms - window.granted_ms <= window_cap_millis(&window.policy)
    }

    fn denial_live(denial: &SharedDenial, now: u64) -> bool {
        denial.denied_ms <= now
            && now < denial.until_ms
            && denial.until_ms - denial.denied_ms <= DENY_COOLDOWN.as_millis() as u64
    }

    fn prune(&mut self, now: u64) {
        self.windows.retain(|window| Self::window_live(window, now));
        self.denied.retain(|denial| Self::denial_live(denial, now));
    }

    fn generation(&self, credential_id: Uuid) -> u64 {
        self.cleared_generation
            .get(&credential_id)
            .copied()
            .unwrap_or(0)
    }

    fn cached(&self, key: &ApprovalKey, policy: &ApprovalPolicy, epoch: u64, now: u64) -> Cached {
        if self.denied.iter().any(|denial| {
            denial.principal == key.principal
                && denial.credential_id == key.credential_id
                && Self::denial_live(denial, now)
        }) {
            return Cached::RecentDeny;
        }
        if self.windows.iter().any(|window| {
            window.principal == key.principal
                && window.credential_id == key.credential_id
                && window.policy == *policy
                && window.epoch == epoch
                && Self::window_live(window, now)
        }) {
            return Cached::Allow;
        }
        Cached::Miss
    }

    fn remove_key(&mut self, key: &ApprovalKey) {
        self.windows.retain(|window| {
            !(window.principal == key.principal && window.credential_id == key.credential_id)
        });
        self.denied.retain(|denial| {
            !(denial.principal == key.principal && denial.credential_id == key.credential_id)
        });
    }

    fn record(
        &mut self,
        key: &ApprovalKey,
        decision: Decision,
        grant: Option<(&ApprovalPolicy, u64)>,
        now: u64,
    ) {
        match decision {
            Decision::Allow => {
                self.remove_key(key);
                if let Some((policy, epoch)) = grant
                    && matches!(policy.mode, ApprovalMode::Window)
                {
                    self.windows.push(SharedWindow {
                        principal: key.principal.clone(),
                        credential_id: key.credential_id,
                        granted_ms: now,
                        expires_ms: now + window_cap_millis(policy),
                        policy: policy.clone(),
                        epoch,
                    });
                }
            }
            Decision::Deny => {
                self.remove_key(key);
                self.denied.push(SharedDenial {
                    principal: key.principal.clone(),
                    credential_id: key.credential_id,
                    denied_ms: now,
                    until_ms: now + DENY_COOLDOWN.as_millis() as u64,
                });
            }
            Decision::Unavailable
            | Decision::TimedOut
            | Decision::QueueFull
            | Decision::RecentDeny => {}
        }
    }

    /// Drop every window and denial for the credential and bump its
    /// generation so in-flight prompts in other processes record nothing.
    fn clear(&mut self, credential_id: Uuid) {
        self.windows
            .retain(|window| window.credential_id != credential_id);
        self.denied
            .retain(|denial| denial.credential_id != credential_id);
        let generation = self.cleared_generation.entry(credential_id).or_insert(0);
        *generation = generation.wrapping_add(1);
    }
}

enum Cached {
    Miss,
    Allow,
    RecentDeny,
}

struct Snapshot {
    cached: Cached,
    generation: u64,
}

/// Backing store for [`SharedApprovalState`]. `update` is one atomic
/// read-modify-write across all processes.
pub(crate) trait ApprovalStateStore: Send + Sync {
    fn load(&self) -> io::Result<SharedApprovalState>;
    fn update(&self, change: &mut dyn FnMut(&mut SharedApprovalState)) -> io::Result<()>;
}

type CodecFn = Arc<dyn Fn(&[u8]) -> io::Result<Vec<u8>> + Send + Sync>;

/// Caller-supplied encrypt/decrypt pair (Piece 3 wires the SOPS one).
#[derive(Clone)]
pub(crate) struct StateCodec {
    pub encrypt: CodecFn,
    pub decrypt: CodecFn,
}

/// `approval-state.json` guarded by `approval.lock` in a shared directory.
/// Without a codec the file is plain JSON; production passes the
/// SOPS pair so it is encrypted at rest.
pub(crate) struct FileApprovalStateStore {
    dir: PathBuf,
    codec: Option<StateCodec>,
    cache: StdMutex<Option<(Vec<u8>, SharedApprovalState)>>,
}

impl FileApprovalStateStore {
    pub(crate) fn new(dir: PathBuf, codec: Option<StateCodec>) -> Self {
        Self {
            dir,
            codec,
            cache: StdMutex::new(None),
        }
    }

    fn read(&self) -> io::Result<SharedApprovalState> {
        let bytes = match std::fs::read(self.dir.join(STATE_FILE)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if let Ok(mut cache) = self.cache.lock() {
                    *cache = None;
                }
                return Ok(SharedApprovalState::default());
            }
            Err(error) => return Err(error),
        };
        if bytes.is_empty() {
            if let Ok(mut cache) = self.cache.lock() {
                *cache = None;
            }
            return Ok(SharedApprovalState::default());
        }
        if let Ok(cache) = self.cache.lock()
            && let Some((cached_bytes, cached_state)) = cache.as_ref()
            && *cached_bytes == bytes
        {
            return Ok(cached_state.clone());
        }
        let plain = match &self.codec {
            Some(codec) => (codec.decrypt)(&bytes)?,
            None => bytes.clone(),
        };
        let state: SharedApprovalState =
            serde_json::from_slice(&plain).map_err(io::Error::other)?;
        if let Ok(mut cache) = self.cache.lock() {
            *cache = Some((bytes, state.clone()));
        }
        Ok(state)
    }

    fn write(&self, state: &SharedApprovalState) -> io::Result<()> {
        use std::io::Write;
        let plain = serde_json::to_vec(state).map_err(io::Error::other)?;
        let bytes = match &self.codec {
            Some(codec) => (codec.encrypt)(&plain)?,
            None => plain,
        };
        let mut temp = tempfile::NamedTempFile::new_in(&self.dir)?;
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist(self.dir.join(STATE_FILE))
            .map_err(|error| error.error)?;
        if let Ok(mut cache) = self.cache.lock() {
            *cache = Some((bytes, state.clone()));
        }
        Ok(())
    }

    fn locked(&self, exclusive: bool) -> io::Result<File> {
        let file = open_lock_file(&self.dir.join(STATE_LOCK_FILE))?;
        let started = std::time::Instant::now();
        loop {
            let result = if exclusive {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            match result {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) => {
                    if started.elapsed() >= LOCK_WAIT {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "approval state lock wait timed out",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TryLockError::Error(error)) => return Err(error),
            }
        }
    }
}

impl ApprovalStateStore for FileApprovalStateStore {
    fn load(&self) -> io::Result<SharedApprovalState> {
        let _lock = self.locked(false)?;
        self.read()
    }

    fn update(&self, change: &mut dyn FnMut(&mut SharedApprovalState)) -> io::Result<()> {
        let _lock = self.locked(true)?;
        let mut state = self.read()?;
        state.prune(unix_millis());
        change(&mut state);
        self.write(&state)
    }
}

struct SharedGate {
    dir: PathBuf,
    store: Arc<dyn ApprovalStateStore>,
}

impl SharedGate {
    fn snapshot(
        &self,
        key: &ApprovalKey,
        policy: &ApprovalPolicy,
        epoch: u64,
    ) -> io::Result<Snapshot> {
        let state = self.store.load()?;
        Ok(Snapshot {
            cached: state.cached(key, policy, epoch, unix_millis()),
            generation: state.generation(key.credential_id),
        })
    }
}

fn open_lock_file(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

fn try_lock_file(file: &File) -> Result<bool, ApprovalError> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(_)) => Err(ApprovalError::Unavailable),
    }
}

/// Machine-wide single active prompt: hold `approval-prompt.lock`. If it is
/// busy, take one of four `approval-queue-N.lock` slots while waiting (all
/// four held means `QueueFull`). Holders that are killed release by kernel.
async fn reserve_shared_slot(dir: &Path, deadline: Instant) -> Result<PromptSlot, ApprovalError> {
    let prompt =
        open_lock_file(&dir.join(PROMPT_LOCK_FILE)).map_err(|_| ApprovalError::Unavailable)?;
    if try_lock_file(&prompt)? {
        return Ok(PromptSlot {
            permit: None,
            lock: Some(prompt),
        });
    }
    let mut queue = None;
    for index in 0..MAX_QUEUED {
        let file = open_lock_file(&dir.join(format!("approval-queue-{index}.lock")))
            .map_err(|_| ApprovalError::Unavailable)?;
        if try_lock_file(&file)? {
            queue = Some(file);
            break;
        }
    }
    let Some(queue) = queue else {
        return Err(ApprovalError::QueueFull);
    };
    let limit = deadline.min(Instant::now() + LOCK_WAIT);
    loop {
        if try_lock_file(&prompt)? {
            drop(queue);
            return Ok(PromptSlot {
                permit: None,
                lock: Some(prompt),
            });
        }
        if Instant::now() >= limit {
            return Err(ApprovalError::TimedOut);
        }
        tokio::time::sleep(LOCK_POLL).await;
    }
}

#[derive(Debug)]
pub(crate) struct ApprovalTicket {
    principal: String,
    credential_id: Uuid,
    operation: ApprovalOp,
    policy: ApprovalPolicy,
    epoch: u64,
}

impl ApprovalTicket {
    fn new(
        principal: &str,
        credential_id: Uuid,
        operation: ApprovalOp,
        policy: ApprovalPolicy,
        epoch: u64,
    ) -> Self {
        Self {
            principal: principal.to_owned(),
            credential_id,
            operation,
            policy,
            epoch,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApprovalError {
    Denied,
    TimedOut,
    Unavailable,
    QueueFull,
    RecentDeny,
    PolicyOwnerControlled,
}

impl ApprovalError {
    pub(crate) fn outcome(self) -> &'static str {
        match self {
            Self::Denied | Self::QueueFull | Self::RecentDeny | Self::PolicyOwnerControlled => {
                "deny"
            }
            Self::TimedOut => "timeout",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Denied => "credential requires owner approval; approval was denied",
            Self::TimedOut => "credential requires owner approval; approval timed out",
            Self::Unavailable => {
                "credential requires owner approval; no approval prompt is available"
            }
            Self::QueueFull => {
                "credential requires owner approval; too many approval requests are pending"
            }
            Self::RecentDeny => "credential requires owner approval; a recent request was denied",
            Self::PolicyOwnerControlled => {
                "approval policy is owner-controlled and cannot be changed through MCP"
            }
        })
    }
}

impl Error for ApprovalError {}

