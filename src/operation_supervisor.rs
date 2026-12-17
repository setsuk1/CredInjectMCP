//! Own authenticated operations independently of a client's response future.
//! A lost connection is not a rollback signal. Admission is bounded, and the
//! owning core explicitly drains (or aborts) this work when it shuts down.
use anyhow::{Context, Result, bail};
use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{sync::Notify, task::AbortHandle};

const MAX_OPERATIONS: usize = 32;
const DEPLOYMENT_CLEANUP_DRAIN: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub(crate) struct OperationSupervisor {
    inner: Arc<Inner>,
}

struct Inner {
    state: Mutex<Active>,
    changed: Notify,
    capacity: usize,
}

#[derive(Default)]
struct Active {
    closed: bool,
    next_id: u64,
    tasks: BTreeMap<u64, AbortHandle>,
}

impl Default for OperationSupervisor {
    fn default() -> Self {
        Self::with_capacity(MAX_OPERATIONS)
    }
}

impl OperationSupervisor {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(Active::default()),
                changed: Notify::new(),
                capacity,
            }),
        }
    }

    pub(crate) async fn run<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: Future<Output = Result<T>> + Send + 'static,
    {
        let handle = {
            let mut active = self
                .inner
                .state
                .lock()
                .expect("operation registry poisoned");
            if active.closed {
                bail!("credential core is shutting down");
            }
            if active.tasks.len() >= self.inner.capacity {
                bail!("credential core is busy; no operation was started");
            }
            active.next_id = active
                .next_id
                .checked_add(1)
                .context("operation counter overflow")?;
            let id = active.next_id;
            // Construct the guard before spawn. It also runs when a task is
            // aborted before its first poll, so shutdown cannot leak an entry.
            let completion = Completion {
                inner: Arc::downgrade(&self.inner),
                id,
            };
            let handle = tokio::spawn(async move {
                let _completion = completion;
                operation.await
            });
            // Keeping the registry lock until insertion prevents a very short
            // operation from removing itself before it has been registered.
            active.tasks.insert(id, handle.abort_handle());
            handle
        };
        handle
            .await
            .context("credential operation was interrupted; inspect status before retrying")?
    }

    /// Reject new operations, then give already authenticated work a bounded
    /// grace period. Aborted transfer work keeps its durable recovery record.
    /// Returns the number of tasks that needed an abort request.
    pub(crate) async fn shutdown(&self, grace: Duration) -> usize {
        self.inner
            .state
            .lock()
            .expect("operation registry poisoned")
            .closed = true;
        let aborted = if tokio::time::timeout(grace, self.drained()).await.is_ok() {
            0
        } else {
            let aborts: Vec<_> = self
                .inner
                .state
                .lock()
                .expect("operation registry poisoned")
                .tasks
                .values()
                .cloned()
                .collect();
            for handle in &aborts {
                handle.abort();
            }
            // Give cancellation guards a scheduling turn to release state locks.
            // Blocking filesystem calls cannot be forcibly interrupted, so never
            // wait indefinitely after the grace period has expired.
            let _ = tokio::time::timeout(DEPLOYMENT_CLEANUP_DRAIN, self.drained()).await;
            aborts.len()
        };
        // Deployment guards transfer cleanup to spawn_blocking from Drop. Wait
        // for those jobs too, including jobs whose owners have already drained.
        if tokio::time::timeout(
            DEPLOYMENT_CLEANUP_DRAIN,
            crate::deployment::wait_for_deployment_cleanups(),
        )
        .await
        .is_err()
        {
            eprintln!(
                "credinject: deployment cleanup remained in flight after the bounded shutdown wait"
            );
        }
        aborted
    }

    async fn drained(&self) {
        loop {
            let changed = self.inner.changed.notified();
            tokio::pin!(changed);
            // Register before checking the map, avoiding a lost wakeup between
            // the empty check and the last operation's completion.
            changed.as_mut().enable();
            if self
                .inner
                .state
                .lock()
                .expect("operation registry poisoned")
                .tasks
                .is_empty()
            {
                return;
            }
            changed.await;
        }
    }
}

struct Completion {
    inner: Weak<Inner>,
    id: u64,
}
impl Drop for Completion {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            inner
                .state
                .lock()
                .expect("operation registry poisoned")
                .tasks
                .remove(&self.id);
            inner.changed.notify_waiters();
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        for task in self
            .state
            .get_mut()
            .expect("operation registry poisoned")
            .tasks
            .values()
        {
            task.abort();
        }
    }
}

