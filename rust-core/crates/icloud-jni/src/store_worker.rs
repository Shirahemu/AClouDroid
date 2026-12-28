//! Dedicated single-threaded blocking worker for `SessionStore` callbacks.
//!
//! Guarantees:
//! - Platform `SessionStore` callbacks NEVER execute on Tokio async reactor threads or on the
//!   Android UI thread.
//! - Requests traverse a strictly bounded `sync_channel` (`DEFAULT_STORE_QUEUE_CAPACITY`).
//! - Every callback runs inside [`CallbackReentrancyGuard`] so re-entering any JNI bridge
//!   entry point from inside a `SessionStore` callback fails closed with `REENTRANCY_DENIED`.
//! - Panics inside a callback backend are caught and mapped fail-closed to `SessionStoreError`
//!   (`CommitUncertain` for `save_atomic`).
//! - Cleanly invokes `on_worker_shutdown` (detaching JNI thread & deleting global ref) on close.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use icloud_session::{SessionStore, SessionStoreError, StoredSessionRecord};

use crate::handles::CallbackReentrancyGuard;
use crate::protocol::DEFAULT_STORE_QUEUE_CAPACITY;

/// Default maximum time `StoreWorkerHandle::shutdown()` waits for the blocking worker to drain
/// and exit before quarantining the worker fail-closed.
pub const DEFAULT_STORE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Explicit write-context binding for `StoreWorkerProxy::save_atomic`.
///
/// Enforces the Stage 2 / Review #9 attempt-bound store ABI:
/// - Initial sign-in commit MUST carry `InitialAttempt { attempt_id > 0 }`.
/// - Routine active-session cookie/token rotation MUST carry `ActiveRefresh { expected_generation >= 1 }`.
/// - Legacy un-scoped `save_atomic` without an explicit mode fails closed (`WriteFailed`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreWriteMode {
    InitialAttempt { attempt_id: u64 },
    ActiveRefresh { expected_generation: u64 },
}

/// RAII guard clearing [`StoreWriteMode`] on drop ONLY if it still matches `installed`
/// (so a delayed superseded attempt A exiting never clobbers newer attempt B's active mode).
pub struct StoreWriteModeGuard {
    state: Arc<WorkerState>,
    installed: StoreWriteMode,
}

impl Drop for StoreWriteModeGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.write_mode.lock() {
            if *guard == Some(self.installed) {
                *guard = None;
            }
        }
    }
}

/// Backend executed exclusively on the dedicated blocking store worker thread.
pub trait StoreBackend: Send + 'static {
    fn on_worker_start(&mut self) {}
    fn on_worker_shutdown(&mut self) {}

    /// Attempt-bound initial sign-in commit (`attempt_id > 0`, `record.generation >= 1`).
    fn save_atomic_for_attempt(
        &mut self,
        attempt_id: u64,
        record: &StoredSessionRecord,
    ) -> Result<(), SessionStoreError>;

    /// Active-session cookie/token refresh (`expected_generation >= 1`, same generation).
    fn save_active_refresh(
        &mut self,
        expected_generation: u64,
        record: &StoredSessionRecord,
    ) -> Result<(), SessionStoreError>;

    /// Legacy un-scoped initial save: always fails closed in production (no bypass).
    fn save_atomic(&mut self, _record: &StoredSessionRecord) -> Result<(), SessionStoreError> {
        Err(SessionStoreError::WriteFailed)
    }

    fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError>;
    fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError>;
    fn complete_cleanup(&mut self) -> Result<(), SessionStoreError>;
    fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError>;
}

enum StoreCommand {
    SaveInitialForAttempt {
        attempt_id: u64,
        record: StoredSessionRecord,
        reply: mpsc::SyncSender<Result<(), SessionStoreError>>,
    },
    SaveActiveRefresh {
        expected_generation: u64,
        record: StoredSessionRecord,
        reply: mpsc::SyncSender<Result<(), SessionStoreError>>,
    },
    Load {
        reply: mpsc::SyncSender<Result<Option<StoredSessionRecord>, SessionStoreError>>,
    },
    MarkCleanupPending {
        reply: mpsc::SyncSender<Result<(), SessionStoreError>>,
    },
    CompleteCleanup {
        reply: mpsc::SyncSender<Result<(), SessionStoreError>>,
    },
    IsCleanupPending {
        reply: mpsc::SyncSender<Result<bool, SessionStoreError>>,
    },
}

struct WorkerState {
    tx: Mutex<Option<SyncSender<StoreCommand>>>,
    join: Mutex<Option<JoinHandle<()>>>,
    done_lock: Mutex<bool>,
    done_cvar: Condvar,
    quarantined: AtomicBool,
    write_mode: Mutex<Option<StoreWriteMode>>,
}

/// Owned handle to the dedicated blocking `SessionStore` callback worker.
pub struct StoreWorkerHandle {
    state: Arc<WorkerState>,
}

/// `icloud_session::SessionStore` proxy forwarding calls to the dedicated blocking worker.
#[derive(Clone)]
pub struct StoreWorkerProxy {
    state: Arc<WorkerState>,
}

impl StoreWorkerHandle {
    pub fn spawn<B: StoreBackend>(
        mut backend: B,
    ) -> Result<(Self, StoreWorkerProxy), std::io::Error> {
        let (tx, rx) = mpsc::sync_channel::<StoreCommand>(DEFAULT_STORE_QUEUE_CAPACITY);
        let state = Arc::new(WorkerState {
            tx: Mutex::new(Some(tx)),
            join: Mutex::new(None),
            done_lock: Mutex::new(false),
            done_cvar: Condvar::new(),
            quarantined: AtomicBool::new(false),
            write_mode: Mutex::new(None),
        });
        let worker_state = Arc::clone(&state);
        let join = thread::Builder::new()
            .name("icloud-jni-store".to_owned())
            .spawn(move || {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    backend.on_worker_start();
                }));

                while let Ok(cmd) = rx.recv() {
                    let _reentry = CallbackReentrancyGuard::enter();
                    match cmd {
                        StoreCommand::SaveInitialForAttempt {
                            attempt_id,
                            record,
                            reply,
                        } => {
                            let res = catch_unwind(AssertUnwindSafe(|| {
                                backend.save_atomic_for_attempt(attempt_id, &record)
                            }))
                            .unwrap_or(Err(SessionStoreError::CommitUncertain));
                            let _ = reply.send(res);
                        }
                        StoreCommand::SaveActiveRefresh {
                            expected_generation,
                            record,
                            reply,
                        } => {
                            let res = catch_unwind(AssertUnwindSafe(|| {
                                backend.save_active_refresh(expected_generation, &record)
                            }))
                            .unwrap_or(Err(SessionStoreError::CommitUncertain));
                            let _ = reply.send(res);
                        }
                        StoreCommand::Load { reply } => {
                            let res = catch_unwind(AssertUnwindSafe(|| backend.load()))
                                .unwrap_or(Err(SessionStoreError::ReadFailed));
                            let _ = reply.send(res);
                        }
                        StoreCommand::MarkCleanupPending { reply } => {
                            let res =
                                catch_unwind(AssertUnwindSafe(|| backend.mark_cleanup_pending()))
                                    .unwrap_or(Err(SessionStoreError::CleanupFailed));
                            let _ = reply.send(res);
                        }
                        StoreCommand::CompleteCleanup { reply } => {
                            let res = catch_unwind(AssertUnwindSafe(|| backend.complete_cleanup()))
                                .unwrap_or(Err(SessionStoreError::CleanupFailed));
                            let _ = reply.send(res);
                        }
                        StoreCommand::IsCleanupPending { reply } => {
                            let res =
                                catch_unwind(AssertUnwindSafe(|| backend.is_cleanup_pending()))
                                    .unwrap_or(Err(SessionStoreError::ReadFailed));
                            let _ = reply.send(res);
                        }
                    }
                }

                let _ = catch_unwind(AssertUnwindSafe(|| {
                    backend.on_worker_shutdown();
                }));

                if let Ok(mut done) = worker_state.done_lock.lock() {
                    *done = true;
                    worker_state.done_cvar.notify_all();
                }
            })?;

        if let Ok(mut join_guard) = state.join.lock() {
            *join_guard = Some(join);
        }
        let handle = Self {
            state: Arc::clone(&state),
        };
        let proxy = StoreWorkerProxy { state };
        Ok((handle, proxy))
    }

    pub fn is_quarantined(&self) -> bool {
        self.state.quarantined.load(Ordering::Acquire)
    }

    /// Non-blocking close of the inbound command channel so no new store commands can be queued.
    pub fn begin_shutdown(&self) {
        if let Ok(mut tx_guard) = self.state.tx.lock() {
            let _ = tx_guard.take();
        }
    }

    /// Marks the worker fail-closed quarantined so any late proxy calls fail immediately.
    pub fn quarantine(&self) {
        self.begin_shutdown();
        self.state.quarantined.store(true, Ordering::Release);
    }

    /// Idempotently closes the bounded channel and waits up to `DEFAULT_STORE_SHUTDOWN_TIMEOUT`
    /// for the blocking worker to drain and release JNI refs; quarantines fail-closed on timeout.
    pub fn shutdown(&self) {
        let _ = self.shutdown_with_timeout(DEFAULT_STORE_SHUTDOWN_TIMEOUT);
    }

    /// Bounded shutdown returning `true` if the worker exited and joined cleanly within `timeout`,
    /// or `false` if it timed out and was quarantined fail-closed without blocking indefinitely.
    pub fn shutdown_with_timeout(&self, timeout: Duration) -> bool {
        self.wait_shutdown_until(Instant::now() + timeout)
    }

    /// Bounded shutdown sharing a caller-owned deadline.
    pub fn wait_shutdown_until(&self, deadline: Instant) -> bool {
        self.begin_shutdown();
        let is_same_thread = self
            .state
            .join
            .lock()
            .ok()
            .and_then(|g| {
                g.as_ref()
                    .map(|h| h.thread().id() == thread::current().id())
            })
            .unwrap_or(false);
        if is_same_thread {
            self.state.quarantined.store(true, Ordering::Release);
            return false;
        }

        let exited = match self.state.done_lock.lock() {
            Ok(mut done) => {
                let mut finished = *done;
                while !finished {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    match self.state.done_cvar.wait_timeout(done, remaining) {
                        Ok((guard, _)) => {
                            done = guard;
                            finished = *done;
                        }
                        Err(_) => {
                            finished = false;
                            break;
                        }
                    }
                }
                finished
            }
            Err(_) => false,
        };

        if exited {
            let join = self.state.join.lock().ok().and_then(|mut g| g.take());
            if let Some(handle) = join {
                let _ = handle.join();
            }
            true
        } else {
            self.state.quarantined.store(true, Ordering::Release);
            false
        }
    }
}

impl Drop for StoreWorkerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl StoreWorkerProxy {
    /// Binds an explicit [`StoreWriteMode`] for the duration of a sign-in establish or
    /// active-session refresh operation. Without an active mode, `save_atomic` fails closed.
    pub fn enter_write_mode(&self, mode: StoreWriteMode) -> StoreWriteModeGuard {
        if let Ok(mut guard) = self.state.write_mode.lock() {
            *guard = Some(mode);
        }
        StoreWriteModeGuard {
            state: Arc::clone(&self.state),
            installed: mode,
        }
    }

    /// Clears `write_mode` immediately (e.g. on `cancel_sign_in`, `logout`, `close`).
    pub fn clear_write_mode(&self) {
        if let Ok(mut guard) = self.state.write_mode.lock() {
            *guard = None;
        }
    }

    fn dispatch<T, F>(
        &self,
        build: F,
        err_on_unavailable: SessionStoreError,
    ) -> Result<T, SessionStoreError>
    where
        F: FnOnce(SyncSender<Result<T, SessionStoreError>>) -> StoreCommand,
    {
        if self.state.quarantined.load(Ordering::Acquire) {
            return Err(err_on_unavailable);
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<T, SessionStoreError>>(1);
        let cmd = build(reply_tx);
        {
            let guard = self.state.tx.lock().map_err(|_| err_on_unavailable)?;
            let Some(tx) = guard.as_ref() else {
                return Err(err_on_unavailable);
            };
            match tx.try_send(cmd) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    return Err(err_on_unavailable);
                }
            }
        }
        reply_rx.recv().unwrap_or(Err(err_on_unavailable))
    }
}

impl SessionStore for StoreWorkerProxy {
    fn save_atomic(&self, record: &StoredSessionRecord) -> Result<(), SessionStoreError> {
        if self.state.quarantined.load(Ordering::Acquire) {
            return Err(SessionStoreError::WriteFailed);
        }
        let mode = self
            .state
            .write_mode
            .lock()
            .ok()
            .and_then(|g| *g)
            .ok_or(SessionStoreError::WriteFailed)?;
        let cloned = record
            .try_clone()
            .map_err(|_| SessionStoreError::WriteFailed)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<(), SessionStoreError>>(1);
        let cmd = match mode {
            StoreWriteMode::InitialAttempt { attempt_id } => {
                if attempt_id == 0 || cloned.generation == 0 {
                    return Err(SessionStoreError::WriteFailed);
                }
                StoreCommand::SaveInitialForAttempt {
                    attempt_id,
                    record: cloned,
                    reply: reply_tx,
                }
            }
            StoreWriteMode::ActiveRefresh {
                expected_generation,
            } => {
                if expected_generation == 0 || cloned.generation != expected_generation {
                    return Err(SessionStoreError::WriteFailed);
                }
                StoreCommand::SaveActiveRefresh {
                    expected_generation,
                    record: cloned,
                    reply: reply_tx,
                }
            }
        };
        // If dispatch fails before sending (queue full / worker closed), no replace happened -> WriteFailed.
        // If reply channel disconnects after send, commit outcome is uncertain -> CommitUncertain.
        {
            let guard = self
                .state
                .tx
                .lock()
                .map_err(|_| SessionStoreError::WriteFailed)?;
            let Some(tx) = guard.as_ref() else {
                return Err(SessionStoreError::WriteFailed);
            };
            match tx.try_send(cmd) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    return Err(SessionStoreError::WriteFailed);
                }
            }
        }
        reply_rx
            .recv()
            .unwrap_or(Err(SessionStoreError::CommitUncertain))
    }

    fn load(&self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
        self.dispatch(
            |reply| StoreCommand::Load { reply },
            SessionStoreError::ReadFailed,
        )
    }

    fn mark_cleanup_pending(&self) -> Result<(), SessionStoreError> {
        self.dispatch(
            |reply| StoreCommand::MarkCleanupPending { reply },
            SessionStoreError::CleanupFailed,
        )
    }

    fn complete_cleanup(&self) -> Result<(), SessionStoreError> {
        self.dispatch(
            |reply| StoreCommand::CompleteCleanup { reply },
            SessionStoreError::CleanupFailed,
        )
    }

    fn is_cleanup_pending(&self) -> Result<bool, SessionStoreError> {
        self.dispatch(
            |reply| StoreCommand::IsCleanupPending { reply },
            SessionStoreError::ReadFailed,
        )
    }
}

/// Adapter allowing any `SessionStore + 'static` (e.g. `InMemorySessionStore`) to run on
/// [`StoreWorkerHandle`] in synthetic tests.
pub struct SessionStoreBackendAdapter<S: SessionStore + 'static> {
    inner: S,
}

impl<S: SessionStore + 'static> SessionStoreBackendAdapter<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S: SessionStore + 'static> StoreBackend for SessionStoreBackendAdapter<S> {
    fn save_atomic_for_attempt(
        &mut self,
        attempt_id: u64,
        record: &StoredSessionRecord,
    ) -> Result<(), SessionStoreError> {
        if attempt_id == 0 || record.generation == 0 {
            return Err(SessionStoreError::WriteFailed);
        }
        self.inner.save_atomic(record)
    }

    fn save_active_refresh(
        &mut self,
        expected_generation: u64,
        record: &StoredSessionRecord,
    ) -> Result<(), SessionStoreError> {
        if expected_generation == 0 || record.generation != expected_generation {
            return Err(SessionStoreError::WriteFailed);
        }
        self.inner.save_atomic(record)
    }

    fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
        self.inner.load()
    }

    fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError> {
        self.inner.mark_cleanup_pending()
    }

    fn complete_cleanup(&mut self) -> Result<(), SessionStoreError> {
        self.inner.complete_cleanup()
    }

    fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError> {
        self.inner.is_cleanup_pending()
    }
}
