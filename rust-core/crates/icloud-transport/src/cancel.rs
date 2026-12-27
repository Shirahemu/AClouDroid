//! Explicit cooperative cancellation token for in-flight requests and response streams.

use std::fmt;
use std::sync::Arc;

use tokio::sync::watch;

/// Cooperative cancellation handle shared between a caller and an in-flight request/stream.
///
/// Cloning produces another handle to the same cancellation state. Calling [`Self::cancel`]
/// wakes all waiters immediately and causes subsequent or in-progress network I/O to abort
/// with [`crate::TransportError::Cancelled`].
#[derive(Clone)]
pub struct CancellationToken {
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl CancellationToken {
    /// Creates a new uncancelled token.
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    /// Signals cancellation to all clones and active operations.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if cancellation has been signalled.
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolves when cancellation is signalled (immediately if already cancelled).
    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow_and_update() {
                return;
            }
        }
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}
