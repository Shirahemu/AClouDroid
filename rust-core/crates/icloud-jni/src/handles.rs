//! Owner/generation/attempt-bound handle tables, bounded cancellation registry, and
//! thread-local callback reentrancy guard.

use std::cell::Cell;
use std::collections::{HashMap, HashSet, VecDeque};

use icloud_photos_facade::{AuthAttemptId, MediaHandle, MediaVariant};
use icloud_transport::CancellationToken;

use crate::error::{BridgeErrorCode, BridgeErrorDto};
use crate::protocol::{
    MAX_AUTH_ATTEMPTS_PER_BRIDGE, MAX_CANCELLATION_HANDLES_PER_BRIDGE, MediaVariantDto,
    OpaqueAuthAttemptHandleDto, OpaqueMediaHandleDto,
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

/// Bounded per-owner table mapping opaque wire 2FA attempt handles to real `AuthAttemptId`s.
pub struct AuthAttemptTable {
    owner_id: u64,
    max_entries: usize,
    entries: HashMap<u64, (u64, AuthAttemptId)>,
    order: VecDeque<u64>,
}

impl AuthAttemptTable {
    pub fn new(owner_id: u64) -> Self {
        Self {
            owner_id,
            max_entries: MAX_AUTH_ATTEMPTS_PER_BRIDGE,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Registers a pending 2FA attempt bound to `(owner_id, attempt_id, session_generation)`.
    pub fn register(
        &mut self,
        session_generation: u64,
        attempt_id: AuthAttemptId,
    ) -> OpaqueAuthAttemptHandleDto {
        let raw_id = attempt_id.as_u64();
        if !self.entries.contains_key(&raw_id) {
            while self.entries.len() >= self.max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(raw_id);
        }
        self.entries
            .insert(raw_id, (session_generation, attempt_id));
        OpaqueAuthAttemptHandleDto {
            owner_id: self.owner_id,
            attempt_id: raw_id,
            session_generation,
        }
    }

    /// Validates owner, generation, and liveness, returning the real `AuthAttemptId`.
    pub fn resolve(
        &self,
        handle: OpaqueAuthAttemptHandleDto,
        current_generation: u64,
    ) -> Result<AuthAttemptId, BridgeErrorDto> {
        if handle.owner_id != self.owner_id {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidHandle));
        }
        let Some(&(stored_gen, attempt_id)) = self.entries.get(&handle.attempt_id) else {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::StaleAttempt));
        };
        if stored_gen != handle.session_generation || stored_gen != current_generation {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::StaleAttempt));
        }
        Ok(attempt_id)
    }

    pub fn remove(&mut self, attempt_id: u64) {
        self.entries.remove(&attempt_id);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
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
/// pending-cancellation handshake that closes the race when `cancel_operation(op_id)`
/// arrives before `register(op_id)`.
pub struct OperationTable {
    closed: bool,
    max_entries: usize,
    active: HashMap<u64, CancellationToken>,
    pending_cancellations: HashSet<u64>,
    pending_order: VecDeque<u64>,
}

impl OperationTable {
    pub fn new() -> Self {
        Self {
            closed: false,
            max_entries: MAX_CANCELLATION_HANDLES_PER_BRIDGE,
            active: HashMap::new(),
            pending_cancellations: HashSet::new(),
            pending_order: VecDeque::new(),
        }
    }

    pub fn register(&mut self, op_id: u64) -> Result<CancellationToken, BridgeErrorDto> {
        if self.closed {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::HandleClosed));
        }
        if op_id == 0 {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
        }
        if self.pending_cancellations.remove(&op_id) {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::Cancelled));
        }
        if self.active.contains_key(&op_id) {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::Conflict));
        }
        if self.active.len() >= self.max_entries {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::QueueFull));
        }
        let token = CancellationToken::new();
        self.active.insert(op_id, token.clone());
        Ok(token)
    }

    pub fn cancel(&mut self, op_id: u64) -> bool {
        if self.closed || op_id == 0 {
            return false;
        }
        if let Some(token) = self.active.get(&op_id) {
            token.cancel();
            return true;
        }
        if self.pending_cancellations.insert(op_id) {
            while self.pending_order.len() >= self.max_entries {
                if let Some(oldest) = self.pending_order.pop_front() {
                    self.pending_cancellations.remove(&oldest);
                } else {
                    break;
                }
            }
            self.pending_order.push_back(op_id);
        }
        true
    }

    pub fn remove(&mut self, op_id: u64) {
        self.active.remove(&op_id);
    }

    pub fn close_and_cancel_all(&mut self) {
        self.closed = true;
        self.pending_cancellations.clear();
        self.pending_order.clear();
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
