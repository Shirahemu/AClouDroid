//! Owner/generation/attempt-bound handle tables, bounded cancellation registry, and
//! thread-local callback reentrancy guard.

use std::cell::Cell;
use std::collections::{HashMap, HashSet, VecDeque};

use icloud_photos_facade::{AuthAttemptId, MediaHandle, MediaVariant};
use icloud_transport::CancellationToken;

use crate::error::{BridgeErrorCode, BridgeErrorDto};
use crate::protocol::{
    MAX_CANCELLATION_HANDLES_PER_BRIDGE, MediaVariantDto, OpaqueAuthAttemptHandleDto,
    OpaqueMediaHandleDto,
};

thread_local! {
    /// Tracks whether the current OS thread is executing inside a Rust -> Kotlin callback.
    /// Any JNI bridge entry point called while this is `true` fails closed immediately with
    /// `BridgeErrorCode::ReentrancyDenied` without acquiring any bridge or session locks.
    static IN_BRIDGE_CALLBACK: Cell<bool> = const { Cell::new(false) };
}

/// RAII guard marking the current thread as inside a platform callback.
pub struct CallbackReentrancyGuard {
    prev: bool,
}

impl CallbackReentrancyGuard {
    pub fn enter() -> Self {
        let prev = IN_BRIDGE_CALLBACK.with(|flag| {
            let old = flag.get();
            flag.set(true);
            old
        });
        Self { prev }
    }
}

impl Drop for CallbackReentrancyGuard {
    fn drop(&mut self) {
        IN_BRIDGE_CALLBACK.with(|flag| flag.set(self.prev));
    }
}

/// Returns `Err(ReentrancyDenied)` if called from inside an active platform callback on this thread.
pub fn ensure_not_reentrant() -> Result<(), BridgeErrorDto> {
    if IN_BRIDGE_CALLBACK.with(Cell::get) {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::ReentrancyDenied));
    }
    Ok(())
}

/// Maximum number of distinct historical `store_attempt_id`s tracked per bridge to prevent
/// attempt-ID reuse without unbounded memory growth.
const MAX_USED_STORE_ATTEMPTS_PER_BRIDGE: usize = 4_096;

struct ActiveAttemptEntry {
    store_attempt_id: u64,
    session_generation: u64,
    facade_attempt_id: Option<AuthAttemptId>,
}

/// Bounded per-owner table binding a single authoritative Secure `store_attempt_id` across
/// the entire `begin_sign_in -> 2FA (SMS/verify) -> saveAtomicForAttempt / cancel` lifecycle.
///
/// Invariants:
/// - Rust NEVER invents its own attempt ID; `store_attempt_id` comes strictly from the caller /
///   Secure coordinator (`authorizeSignInAttempt()`).
/// - Every `store_attempt_id` is single-use: replaying a cancelled, superseded, or completed
///   `store_attempt_id` fails closed with `Conflict` / `StaleAttempt`.
/// - Only one attempt may be active at a time; starting B supersedes A without letting
///   delayed A clobber B.
pub struct AuthAttemptTable {
    owner_id: u64,
    active: Option<ActiveAttemptEntry>,
    used_store_attempts: HashSet<u64>,
}

impl AuthAttemptTable {
    pub fn new(owner_id: u64) -> Self {
        Self {
            owner_id,
            active: None,
            used_store_attempts: HashSet::new(),
        }
    }

    /// Claims a brand-new authoritative `store_attempt_id` for `begin_sign_in`.
    /// Rejects `0` (`InvalidRequest`), any previously used ID (`Conflict`), or saturation (`QueueFull`).
    pub fn claim_store_attempt(
        &mut self,
        store_attempt_id: u64,
        session_generation: u64,
    ) -> Result<(), BridgeErrorDto> {
        if !crate::scoped::valid_long(store_attempt_id) {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
        }
        if self.used_store_attempts.contains(&store_attempt_id) {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::Conflict));
        }
        if self.used_store_attempts.len() >= MAX_USED_STORE_ATTEMPTS_PER_BRIDGE {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::QueueFull));
        }
        self.used_store_attempts.insert(store_attempt_id);
        self.active = Some(ActiveAttemptEntry {
            store_attempt_id,
            session_generation,
            facade_attempt_id: None,
        });
        Ok(())
    }

    /// Binds `facade_attempt_id` ONLY if `store_attempt_id` is still the active attempt.
    /// If A was cancelled or superseded by B while in flight, fails closed with `Cancelled`
    /// without disturbing B.
    pub fn bind_facade_attempt(
        &mut self,
        store_attempt_id: u64,
        session_generation: u64,
        facade_attempt_id: AuthAttemptId,
    ) -> Result<OpaqueAuthAttemptHandleDto, BridgeErrorDto> {
        let Some(active) = self.active.as_mut() else {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::Cancelled));
        };
        if active.store_attempt_id != store_attempt_id {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::Cancelled));
        }
        active.session_generation = session_generation;
        active.facade_attempt_id = Some(facade_attempt_id);
        Ok(OpaqueAuthAttemptHandleDto {
            owner_id: self.owner_id,
            attempt_id: store_attempt_id,
            session_generation,
        })
    }

    /// Validates owner, generation, and liveness, returning `(store_attempt_id, facade_attempt_id)`.
    pub fn resolve(
        &self,
        handle: OpaqueAuthAttemptHandleDto,
        current_generation: u64,
    ) -> Result<(u64, AuthAttemptId), BridgeErrorDto> {
        if handle.owner_id != self.owner_id {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidHandle));
        }
        let Some(active) = self.active.as_ref() else {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::StaleAttempt));
        };
        if active.store_attempt_id != handle.attempt_id
            || active.session_generation != handle.session_generation
            || active.session_generation != current_generation
        {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::StaleAttempt));
        }
        let Some(facade_id) = active.facade_attempt_id else {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::StaleAttempt));
        };
        Ok((active.store_attempt_id, facade_id))
    }

    /// Clears the active attempt ONLY if it still matches `store_attempt_id` (never clobbers B).
    /// `store_attempt_id` remains permanently in `used_store_attempts` to prevent reuse.
    pub fn clear_active_if_matching(&mut self, store_attempt_id: u64) {
        if self
            .active
            .as_ref()
            .is_some_and(|a| a.store_attempt_id == store_attempt_id)
        {
            self.active = None;
        }
    }

    /// Clears any active attempt (e.g. on `cancel_sign_in`, `logout`, `retry_cleanup`, `close`),
    /// preserving `used_store_attempts` so previously used IDs can never be replayed.
    pub fn clear(&mut self) {
        self.active = None;
    }
}

/// Bounded per-owner, generation-scoped table mapping opaque wire media handles to
/// real `icloud_photos_facade::MediaHandle`s.
pub struct MediaHandleTable {
    owner_id: u64,
    active_generation: Option<u64>,
    max_entries: usize,
    entries: HashMap<(u64, u64, MediaVariant), MediaHandle>,
    order: VecDeque<(u64, u64, MediaVariant)>,
}

impl MediaHandleTable {
    pub fn new(owner_id: u64, max_entries: usize) -> Self {
        Self {
            owner_id,
            active_generation: None,
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn register(&mut self, handle: MediaHandle) -> OpaqueMediaHandleDto {
        let generation = handle.generation();
        if self.active_generation != Some(generation) {
            self.entries.clear();
            self.order.clear();
            self.active_generation = Some(generation);
        }
        let key = (generation, handle.token_id(), handle.variant());
        if !self.entries.contains_key(&key) {
            while self.entries.len() >= self.max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(key);
        }
        self.entries.insert(key, handle);
        OpaqueMediaHandleDto {
            owner_id: self.owner_id,
            generation,
            token_id: handle.token_id(),
            variant: MediaVariantDto::from(handle.variant()),
        }
    }

    pub fn resolve(
        &self,
        dto: OpaqueMediaHandleDto,
        current_generation: u64,
    ) -> Result<MediaHandle, BridgeErrorDto> {
        if dto.owner_id != self.owner_id {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidHandle));
        }
        if dto.generation != current_generation
            || self.active_generation != Some(current_generation)
        {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::SessionInvalidated));
        }
        let key = (
            dto.generation,
            dto.token_id,
            MediaVariant::from(dto.variant),
        );
        self.entries
            .get(&key)
            .copied()
            .ok_or_else(|| BridgeErrorDto::simple(BridgeErrorCode::StaleMediaHandle))
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.active_generation = None;
    }
}

/// Bounded per-owner registry of in-flight operation cancellation tokens with a
/// fail-closed pending-cancellation handshake that NEVER silently evicts an already-confirmed
/// cancellation and rejects replayed `op_id`s.
pub struct OperationTable {
    closed: bool,
    max_entries: usize,
    active: HashMap<u64, CancellationToken>,
    pending_cancellations: HashSet<u64>,
    contiguous_completed_watermark: u64,
    completed_above_watermark: HashSet<u64>,
}

impl OperationTable {
    pub fn new() -> Self {
        Self {
            closed: false,
            max_entries: MAX_CANCELLATION_HANDLES_PER_BRIDGE,
            active: HashMap::new(),
            pending_cancellations: HashSet::new(),
            contiguous_completed_watermark: 0,
            completed_above_watermark: HashSet::new(),
        }
    }

    fn is_completed(&self, op_id: u64) -> bool {
        op_id <= self.contiguous_completed_watermark
            || self.completed_above_watermark.contains(&op_id)
    }

    fn mark_completed(&mut self, op_id: u64) {
        if op_id == 0 || self.is_completed(op_id) {
            return;
        }
        self.completed_above_watermark.insert(op_id);
        while let Some(next) = self.contiguous_completed_watermark.checked_add(1) {
            if self.completed_above_watermark.remove(&next) {
                self.contiguous_completed_watermark = next;
            } else {
                break;
            }
        }
    }

    pub fn register(&mut self, op_id: u64) -> Result<CancellationToken, BridgeErrorDto> {
        if self.closed {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::HandleClosed));
        }
        if !crate::scoped::valid_long(op_id) {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
        }
        if self.is_completed(op_id) || self.active.contains_key(&op_id) {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::Conflict));
        }
        if self.pending_cancellations.remove(&op_id) {
            self.mark_completed(op_id);
            return Err(BridgeErrorDto::simple(BridgeErrorCode::Cancelled));
        }
        if self.active.len() >= self.max_entries
            || self.completed_above_watermark.len() >= self.max_entries.saturating_mul(4)
        {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::QueueFull));
        }
        let token = CancellationToken::new();
        self.active.insert(op_id, token.clone());
        Ok(token)
    }

    /// Signals cancellation for `op_id`.
    ///
    /// - Active op -> cancels its token and returns `Ok(true)`.
    /// - Already-pending op -> idempotent `Ok(true)`.
    /// - Already-completed op -> late cancel returns `Ok(false)` without consuming a pending slot.
    /// - Closed table -> returns `Err(HandleClosed)`.
    /// - Pending table at capacity -> fails closed with `Err(QueueFull)` (never evicts an
    ///   already-acknowledged cancellation).
    pub fn cancel(&mut self, op_id: u64) -> Result<bool, BridgeErrorDto> {
        if self.closed {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::HandleClosed));
        }
        if !crate::scoped::valid_long(op_id) {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
        }
        if let Some(token) = self.active.get(&op_id) {
            token.cancel();
            return Ok(true);
        }
        if self.pending_cancellations.contains(&op_id) {
            return Ok(true);
        }
        if self.is_completed(op_id) {
            return Ok(false);
        }
        if self.pending_cancellations.len() >= self.max_entries {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::QueueFull));
        }
        self.pending_cancellations.insert(op_id);
        Ok(true)
    }

    pub fn remove(&mut self, op_id: u64) {
        if self.active.remove(&op_id).is_some() {
            self.mark_completed(op_id);
        }
    }

    pub fn close_and_cancel_all(&mut self) {
        self.closed = true;
        self.pending_cancellations.clear();
        self.completed_above_watermark.clear();
        for (_, token) in self.active.drain() {
            token.cancel();
        }
    }
}

impl Default for OperationTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Trusted, platform-configured root directory for generation-scoped `StagedFile` downloads.
///
/// Enforces:
/// - Absolute existing directory verified with `symlink_metadata` (no-follow).
/// - Safe ASCII `artifact_key` (`[A-Za-z0-9_-]{1,64}`) — UI never passes arbitrary paths.
/// - Generation/epoch-isolated subdirectory (`gen-<generation>`) checked with `symlink_metadata`.
/// - Rejects any symlink at root, generation dir, `temp_path`, or `final_path` fail-closed.
#[derive(Clone, Debug)]
pub struct TrustedStagedMediaRoot {
    canonical_root: std::path::PathBuf,
}

impl TrustedStagedMediaRoot {
    pub fn new(raw_root: &str) -> Result<Self, BridgeErrorDto> {
        if raw_root.is_empty() || raw_root.contains('\0') {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
        }
        let path = std::path::Path::new(raw_root);
        if !path.is_absolute() {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
        }
        // No-follow check on the configured root itself: reject symlinks.
        let meta = std::fs::symlink_metadata(path)
            .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation))?;
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_dir() {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
        }
        let canonical_root = std::fs::canonicalize(path)
            .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation))?;
        Ok(Self { canonical_root })
    }

    /// Resolves a generation-scoped `(temp_path, final_path, relative_path)` strictly inside
    /// `canonical_root/gen-<generation>/` with no-follow symlink checks.
    pub fn resolve_staged_destination(
        &self,
        owner_id: u64,
        generation: u64,
        op_id: u64,
        artifact_key: &str,
    ) -> Result<(std::path::PathBuf, std::path::PathBuf, String), BridgeErrorDto> {
        if !is_valid_artifact_key(artifact_key) {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
        }

        // Re-verify root has not been replaced by a symlink.
        verify_dir_no_follow(&self.canonical_root)?;

        let gen_dir_name = format!("gen-{generation}");
        let gen_dir = self.canonical_root.join(&gen_dir_name);
        match std::fs::symlink_metadata(&gen_dir) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() || !ft.is_dir() {
                    return Err(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&gen_dir)
                    .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::MediaSinkFailed))?;
                verify_dir_no_follow(&gen_dir)?;
            }
            Err(_) => return Err(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation)),
        }

        let temp_name = format!(".tmp-{owner_id}-{op_id}-{artifact_key}");
        let temp_path = gen_dir.join(temp_name);
        let final_path = gen_dir.join(artifact_key);

        reject_if_symlink(&temp_path)?;
        reject_if_symlink(&final_path)?;

        let relative_path = format!("{gen_dir_name}/{artifact_key}");
        Ok((temp_path, final_path, relative_path))
    }
}

fn verify_dir_no_follow(path: &std::path::Path) -> Result<(), BridgeErrorDto> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation))?;
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_dir() {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
    }
    Ok(())
}

fn reject_if_symlink(path: &std::path::Path) -> Result<(), BridgeErrorDto> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.file_type().is_dir() {
                Err(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation))
            } else {
                Ok(())
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation)),
    }
}

pub fn is_valid_artifact_key(key: &str) -> bool {
    if key.is_empty() || key.len() > crate::protocol::MAX_ARTIFACT_KEY_LEN {
        return false;
    }
    key.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
