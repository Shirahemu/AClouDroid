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
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use icloud_session::{SessionStore, SessionStoreError, StoredSessionRecord};

use crate::handles::CallbackReentrancyGuard;
use crate::protocol::DEFAULT_STORE_QUEUE_CAPACITY;

/// Backend executed exclusively on the dedicated blocking store worker thread.
pub trait StoreBackend: Send + 'static {
    fn on_worker_start(&mut self) {}
    fn on_worker_shutdown(&mut self) {}
    fn save_atomic(&mut self, record: &StoredSessionRecord) -> Result<(), SessionStoreError>;
    fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError>;
    fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError>;
    fn complete_cleanup(&mut self) -> Result<(), SessionStoreError>;
    fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError>;
}

enum StoreCommand {
    SaveAtomic {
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
        let join = thread::Builder::new()
            .name("icloud-jni-store".to_owned())
            .spawn(move || {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    backend.on_worker_start();
                }));

                while let Ok(cmd) = rx.recv() {
                    let _reentry = CallbackReentrancyGuard::enter();
                    match cmd {
                        StoreCommand::SaveAtomic { record, reply } => {
                            let res =
                                catch_unwind(AssertUnwindSafe(|| backend.save_atomic(&record)))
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
            })?;

        let state = Arc::new(WorkerState {
            tx: Mutex::new(Some(tx)),
            join: Mutex::new(Some(join)),
        });
        let handle = Self {
            state: Arc::clone(&state),
        };
        let proxy = StoreWorkerProxy { state };
        Ok((handle, proxy))
    }

    /// Idempotently closes the bounded channel and joins the blocking worker thread so
    /// platform JNI global refs and thread attachments are released deterministically.
    pub fn shutdown(&self) {
        if let Ok(mut tx_guard) = self.state.tx.lock() {
            let _ = tx_guard.take();
        }
        let join = self.state.join.lock().ok().and_then(|mut g| g.take());
        if let Some(handle) = join {
            // Avoid self-join if shutdown is ever triggered unexpectedly on the worker thread.
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for StoreWorkerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl StoreWorkerProxy {
    fn dispatch<T, F>(
        &self,
        build: F,
        err_on_unavailable: SessionStoreError,
    ) -> Result<T, SessionStoreError>
    where
        F: FnOnce(SyncSender<Result<T, SessionStoreError>>) -> StoreCommand,
    {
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
        let cloned = record
            .try_clone()
            .map_err(|_| SessionStoreError::WriteFailed)?;
        // If dispatch fails before sending (queue full / worker closed), no replace happened -> WriteFailed.
        // If reply channel disconnects after send, commit outcome is uncertain -> CommitUncertain.
        let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<(), SessionStoreError>>(1);
        {
            let guard = self
                .state
                .tx
                .lock()
                .map_err(|_| SessionStoreError::WriteFailed)?;
            let Some(tx) = guard.as_ref() else {
                return Err(SessionStoreError::WriteFailed);
            };
            match tx.try_send(StoreCommand::SaveAtomic {
                record: cloned,
                reply: reply_tx,
            }) {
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
    fn save_atomic(&mut self, record: &StoredSessionRecord) -> Result<(), SessionStoreError> {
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
