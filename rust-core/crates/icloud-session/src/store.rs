//! Session persistence boundary with atomic-write and durable-cleanup-marker semantics.
//!
//! [`InMemorySessionStore`] is a complete in-memory implementation for synthetic tests only.
//! It does **not** persist across process restarts. Actual Android Keystore-backed encrypted
//! storage is a later platform integration task; plaintext persistence is forbidden.

use std::fmt;
use std::sync::Mutex;

use icloud_transport::SecretValue;
use icloud_types::Region;

use crate::endpoints::Dsid;
use crate::error::SessionStoreError;

/// Serialized session record handed to a platform-encrypted [`SessionStore`].
///
/// Redacts all sensitive fields in `Debug` and zeroizes owned secret buffers on drop.
pub struct StoredSessionRecord {
    pub region: Region,
    pub dsid: Dsid,
    pub generation: u64,
    pub cookie_header: SecretValue,
    pub client_id: String,
}

impl StoredSessionRecord {
    /// Clones this record by explicitly re-wrapping its secret cookie header.
    pub fn try_clone(&self) -> Result<Self, SessionStoreError> {
        let cookie_header = SecretValue::new(self.cookie_header.expose_secret())
            .map_err(|_| SessionStoreError::ReadFailed)?;
        Ok(Self {
            region: self.region,
            dsid: self.dsid.clone(),
            generation: self.generation,
            cookie_header,
            client_id: self.client_id.clone(),
        })
    }
}

impl fmt::Debug for StoredSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSessionRecord")
            .field("region", &self.region)
            .field("dsid", &self.dsid)
            .field("generation", &self.generation)
            .field("has_cookies", &true)
            .finish()
    }
}

/// Durable, atomic encrypted session storage contract.
///
/// Implementations must guarantee:
/// 1. [`Self::save_atomic`] commits all-or-nothing; a failure must never leave a partial or
///    corrupted valid session.
/// 2. [`Self::mark_cleanup_pending`] persists a durable cleanup marker before local data wipe,
///    preventing session restoration or new sign-in until [`Self::complete_cleanup`] succeeds
///    (see `docs/PRIVACY.md`).
/// 3. Secret material is never stored in plaintext.
pub trait SessionStore: Send + Sync {
    fn save_atomic(&self, record: &StoredSessionRecord) -> Result<(), SessionStoreError>;
    fn load(&self) -> Result<Option<StoredSessionRecord>, SessionStoreError>;
    fn mark_cleanup_pending(&self) -> Result<(), SessionStoreError>;
    fn complete_cleanup(&self) -> Result<(), SessionStoreError>;
    fn is_cleanup_pending(&self) -> Result<bool, SessionStoreError>;
}

#[derive(Default)]
struct InMemoryState {
    record: Option<StoredSessionRecord>,
    cleanup_pending: bool,
    fail_next_save: bool,
    fail_next_save_uncertain: bool,
    fail_next_mark_cleanup: bool,
    fail_next_cleanup: bool,
}

/// Complete in-memory [`SessionStore`] for synthetic tests.
///
/// **Not durable across process restarts.** Platform-encrypted Android Keystore storage is
/// implemented in a separate integration phase.
#[derive(Default)]
pub struct InMemorySessionStore {
    inner: Mutex<InMemoryState>,
}

impl InMemorySessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test helper: causes the next [`SessionStore::save_atomic`] call to fail with
    /// [`SessionStoreError::WriteFailed`] (known-no-commit) without modifying any previously
    /// committed record.
    pub fn fail_next_save(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.fail_next_save = true;
        }
    }

    /// Test helper: causes the next [`SessionStore::save_atomic`] call to overwrite the
    /// durable slot (simulating a rename whose post-commit `fsync`/confirmation failed) and
    /// return [`SessionStoreError::CommitUncertain`].
    pub fn fail_next_save_uncertain(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.fail_next_save_uncertain = true;
        }
    }

    /// Test helper: causes the next [`SessionStore::mark_cleanup_pending`] call to fail.
    pub fn fail_next_mark_cleanup(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.fail_next_mark_cleanup = true;
        }
    }

    /// Test helper: causes the next [`SessionStore::complete_cleanup`] call to fail,
    /// leaving the cleanup-pending marker set.
    pub fn fail_next_cleanup(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.fail_next_cleanup = true;
        }
    }
}

impl fmt::Debug for InMemorySessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (has_record, cleanup_pending) = match self.inner.lock() {
            Ok(guard) => (guard.record.is_some(), guard.cleanup_pending),
            Err(_) => (false, true),
        };
        f.debug_struct("InMemorySessionStore")
            .field("has_record", &has_record)
            .field("cleanup_pending", &cleanup_pending)
            .finish()
    }
}

impl SessionStore for InMemorySessionStore {
    fn save_atomic(&self, record: &StoredSessionRecord) -> Result<(), SessionStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| SessionStoreError::WriteFailed)?;
        if guard.cleanup_pending {
            return Err(SessionStoreError::WriteFailed);
        }
        if guard.fail_next_save {
            guard.fail_next_save = false;
            return Err(SessionStoreError::WriteFailed);
        }
        let cloned = record
            .try_clone()
            .map_err(|_| SessionStoreError::WriteFailed)?;
        guard.record = Some(cloned);
        if guard.fail_next_save_uncertain {
            guard.fail_next_save_uncertain = false;
            return Err(SessionStoreError::CommitUncertain);
        }
        Ok(())
    }

    fn load(&self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| SessionStoreError::ReadFailed)?;
        if guard.cleanup_pending {
            return Ok(None);
        }
        match &guard.record {
            Some(rec) => Ok(Some(rec.try_clone()?)),
            None => Ok(None),
        }
    }

    fn mark_cleanup_pending(&self) -> Result<(), SessionStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| SessionStoreError::CleanupFailed)?;
        if guard.fail_next_mark_cleanup {
            guard.fail_next_mark_cleanup = false;
            return Err(SessionStoreError::CleanupFailed);
        }
        guard.cleanup_pending = true;
        guard.record = None;
        Ok(())
    }

    fn complete_cleanup(&self) -> Result<(), SessionStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| SessionStoreError::CleanupFailed)?;
        if guard.fail_next_cleanup {
            guard.fail_next_cleanup = false;
            return Err(SessionStoreError::CleanupFailed);
        }
        guard.record = None;
        guard.cleanup_pending = false;
        Ok(())
    }

    fn is_cleanup_pending(&self) -> Result<bool, SessionStoreError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| SessionStoreError::ReadFailed)?;
        Ok(guard.cleanup_pending)
    }
}
