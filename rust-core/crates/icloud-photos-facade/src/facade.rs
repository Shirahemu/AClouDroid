//! Lifecycle-bound account/session + read-only Photos facade (`AccountPhotosFacade`).
//!
//! Connects [`icloud_auth::WebAuthFlow`] / [`icloud_auth::AuthOutcome`] /
//! [`icloud_session::SessionSeed`], [`icloud_session::SessionHandle`], and
//! [`icloud_photos::PhotosServiceContext`] / [`icloud_photos::PhotosTransport`] /
//! [`icloud_photos::PhotosService`] behind a typed, bounded, JNI-facing Rust contract.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use icloud_auth::{AuthHttpClient, AuthOutcome, SecretPassword, VerificationMethod, WebAuthFlow};
use icloud_photos::{
    AlbumAssetsPage, AlbumAssetsRequest, ChangesRequest, CountsRequest, LibraryCounts,
    LibraryPageRequest, MasterPayload, MediaDownloadRequest, PaginationLimits, PhotoAlbum,
    PhotoAlbumRelation, PhotoChangesPage, PhotoItem, PhotoPage, PhotosError, PhotosService,
    PhotosServiceContext, RecentlyDeletedIds, RecentlyDeletedPageRequest, RefreshUrlsRequest,
    RefreshUrlsResult, RefreshedUrls, SmartAlbumPageRequest, ZoneStatus,
};
use icloud_session::{
    ActiveSessionSnapshot, SessionBinding, SessionError, SessionHandle, SessionHttpClient,
    SessionSeed, SessionStateKind, SessionStore, SessionStoreError,
};
use icloud_transport::{CancellationToken, Transport};
use icloud_types::Region;

use crate::contract::{
    AuthAttemptId, BoundedMediaDestination, FacadeAlbum, FacadeAlbumAssetsPage,
    FacadeAlbumRelation, FacadeLimits, FacadeMasterPayload, FacadeMediaDownloadRequest,
    FacadeMediaDownloadResult, FacadePhotoChangesPage, FacadePhotoItem, FacadePhotoPage,
    FacadeRefreshUrlsResult, FacadeRefreshedMediaHandles, FacadeSecondFactorChallenge,
    FacadeSessionStatus, MediaVariant, SignInOutcome,
};
use crate::error::FacadeError;
use crate::registry::MediaHandleRegistry;
use crate::transport::{
    AbortRecorder, FacadeLifecycleState, FacadeMediaSink, MediaHttpClient,
    SessionBoundPhotosTransport, map_permit_error, verify_binding_current,
};

struct ActiveAuthAttempt {
    id: u64,
    cancel: CancellationToken,
}

/// Tracks monotonic authentication attempt IDs and per-attempt cancellation tokens so a
/// late `begin_sign_in` or `verify_second_factor` can never resurrect a logged-out session
/// or overwrite a newer login/account switch.
struct AuthAttemptState {
    next_attempt_id: u64,
    active: Option<ActiveAuthAttempt>,
}

impl AuthAttemptState {
    fn new() -> Self {
        Self {
            next_attempt_id: 0,
            active: None,
        }
    }

    /// Starts a new attempt, cancelling any prior attempt immediately.
    fn begin_new(&mut self) -> (u64, CancellationToken) {
        if let Some(prev) = self.active.take() {
            prev.cancel.cancel();
        }
        self.next_attempt_id = self.next_attempt_id.saturating_add(1);
        let id = self.next_attempt_id;
        let cancel = CancellationToken::new();
        self.active = Some(ActiveAuthAttempt {
            id,
            cancel: cancel.clone(),
        });
        (id, cancel)
    }

    /// Cancels any active attempt and advances the attempt counter so in-flight auth cannot
    /// commit after `cancel_sign_in`, `logout`, `establish_seed`, or `restore_session`.
    fn invalidate_all(&mut self) {
        self.next_attempt_id = self.next_attempt_id.saturating_add(1);
        if let Some(prev) = self.active.take() {
            prev.cancel.cancel();
        }
    }

    /// Clears `active` ONLY if it still matches `attempt_id` (never clobbers a newer attempt).
    fn clear_if_matching(&mut self, attempt_id: u64) {
        if self.active.as_ref().is_some_and(|a| a.id == attempt_id) {
            self.active = None;
        }
    }

    /// Returns the cancellation token for `attempt_id` ONLY if it is still the active,
    /// uncancelled attempt.
    fn active_cancel_for(&self, attempt_id: u64) -> Option<CancellationToken> {
        let cur = self.active.as_ref()?;
        if cur.id == attempt_id && !cur.cancel.is_cancelled() {
            Some(cur.cancel.clone())
        } else {
            None
        }
    }

    fn is_in_progress(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|a| !a.cancel.is_cancelled())
    }
}

struct PendingAuthFlow<A> {
    attempt_id: u64,
    flow: WebAuthFlow<A>,
}

/// Owned, concurrency-safe, read-only account + Photos facade bound to one explicit [`Region`].
///
/// Design invariants:
/// - No global mutable state; callers own the facade instance.
/// - Never exports raw cookies, HTTP headers, DSIDs, `ckdatabasews` URLs, or signed CDN URLs.
/// - Never uses [`icloud_photos::SessionCookieSet`] as a production credential provider.
/// - Every authenticated Photos JSON call executes exclusively through
///   [`SessionHandle::execute_account_request_bounded`] with mandatory `(dsid, generation)`
///   binding and pre-read `max_response_bytes`.
/// - Every signed CDN media download executes strictly in `CookieFree` scope with
///   `IdentityOnly` encoding, zero session credentials, and a concrete [`BoundedMediaDestination`]
///   (never an arbitrary user callback under `publish_gate`).
/// - Final local publication (`FacadeMediaSink::commit` and JSON handle registration) is
///   linearized against `logout`, `401`/`421` revocation, and account switch via
///   [`SessionHandle::acquire_publish_permit`].
/// - Lock order: `session_transition_lock` -> `auth_state` / `SessionHandle` (`publish_gate` ->
///   `state` -> `store`) -> `lifecycle` (`FacadeLifecycleState`). Never held across `.await`.
pub struct AccountPhotosFacade<A, C, M, St> {
    region: Region,
    auth_client: Arc<A>,
    session: SessionHandle<C, St>,
    media_client: Arc<M>,
    limits: FacadeLimits,
    lifecycle: Arc<Mutex<FacadeLifecycleState>>,
    /// Serializes synchronous facade-level transitions (`establish_seed`,
    /// `establish_seed_for_attempt`, `logout` initiation, `restore_session` install) so a late
    /// auth attempt cannot race with `logout` or a newer login. Never held across `.await`.
    session_transition_lock: Mutex<()>,
    auth_state: Mutex<AuthAttemptState>,
    auth_flow: tokio::sync::Mutex<Option<PendingAuthFlow<A>>>,
}

impl<St: SessionStore + 'static> AccountPhotosFacade<Transport, Transport, Transport, St> {
    /// Production constructor wiring a single accepted [`icloud_transport::Transport`] and
    /// [`SessionStore`] into `icloud-auth`, `icloud-session`, and `icloud-photos`.
    pub fn new_with_transport(
        region: Region,
        transport: Arc<Transport>,
        store: Arc<St>,
        limits: FacadeLimits,
    ) -> Result<Self, FacadeError> {
        limits.validate()?;
        let session = SessionHandle::new(region, Arc::clone(&transport), store)?;
        Self::from_parts(region, Arc::clone(&transport), session, transport, limits)
    }
}

impl<A, C, M, St> AccountPhotosFacade<A, C, M, St>
where
    A: AuthHttpClient + 'static,
    C: SessionHttpClient + 'static,
    M: MediaHttpClient + 'static,
    St: SessionStore + 'static,
{
    /// Constructs a facade from explicit compile-time separated auth, session, and media
    /// boundaries (used by both [`Self::new_with_transport`] and synthetic integration tests).
    pub fn from_parts(
        region: Region,
        auth_client: Arc<A>,
        session: SessionHandle<C, St>,
        media_client: Arc<M>,
        limits: FacadeLimits,
    ) -> Result<Self, FacadeError> {
        limits.validate()?;
        if session.summary().region != region {
            return Err(FacadeError::RegionMismatch);
        }
        Ok(Self {
            region,
            auth_client,
            session,
            media_client,
            limits,
            lifecycle: Arc::new(Mutex::new(FacadeLifecycleState::new(
                limits.max_media_handles,
            ))),
            session_transition_lock: Mutex::new(()),
            auth_state: Mutex::new(AuthAttemptState::new()),
            auth_flow: tokio::sync::Mutex::new(None),
        })
    }

    /// The common bridge's service-scoped composition root reuses this exact authenticated session.
    /// No raw credentials are exposed; all network operations use SessionHandle policy/cancellation.
    pub fn service_session(&self) -> SessionHandle<C, St> {
        self.session.clone()
    }

    pub const fn region(&self) -> Region {
        self.region
    }

    pub const fn limits(&self) -> FacadeLimits {
        self.limits
    }

    /// Returns a UI/JNI-safe status snapshot excluding cookies, headers, DSID, and raw URLs.
    pub fn status(&self) -> FacadeSessionStatus {
        let auth_in_progress = self
            .auth_state
            .lock()
            .map(|g| g.is_in_progress())
            .unwrap_or(false);
        FacadeSessionStatus {
            summary: self.session.summary(),
            auth_in_progress,
        }
    }

    /// Cancels any pending authentication/2FA attempt immediately, synchronized under
    /// `session_transition_lock` with `begin_sign_in`, `establish_seed_for_attempt`,
    /// `establish_seed`, and `logout`, so a stale attempt can never store a pending 2FA flow
    /// or commit a session.
    pub fn cancel_sign_in(&self) {
        let _transition_guard = self.session_transition_lock.lock();
        self.cancel_sign_in_locked();
    }

    /// Internal helper: caller MUST already hold `session_transition_lock`.
    fn cancel_sign_in_locked(&self) {
        if let Ok(mut guard) = self.auth_state.lock() {
            guard.invalidate_all();
        }
        if let Ok(mut flow_guard) = self.auth_flow.try_lock()
            && let Some(mut pending) = flow_guard.take()
        {
            pending.flow.cancel();
        }
    }

    /// Begins direct IDMS Web SRP-6a sign-in for the facade's explicit [`Region`].
    ///
    /// Bound to a unique monotonic opaque [`AuthAttemptId`] and per-attempt cancellation token,
    /// linearized with `cancel_sign_in`, `logout`, `establish_seed`, and
    /// `establish_seed_for_attempt` under `session_transition_lock` (never held across `.await`):
    /// - Concurrent `logout()`, `cancel_sign_in()`, `switch_account_with_seed()`, or a newer
    ///   `begin_sign_in()` immediately invalidates this attempt so a late `SessionSeed` can
    ///   never resurrect a logged-out session or overwrite a newer login.
    /// - Failure or cancellation clears ONLY this attempt, never a newer attempt.
    /// - **External `CancellationToken` commit-point semantics (JNI/UI contract):** cancelling
    ///   `cancel` strictly before the pre-commit check inside `establish_seed_for_attempt`
    ///   blocks `SessionHandle::establish` and returns `Err(FacadeError::Cancelled)`. Once the
    ///   irreversible synchronous commit has started under `session_transition_lock`, a
    ///   resulting `Ok(SignInOutcome::Authenticated(_))` represents a committed active session
    ///   that the UI/JNI layer must consume (never treat as cancelled without calling `logout()`).
    pub async fn begin_sign_in(
        &self,
        apple_id: &str,
        password: SecretPassword,
        cancel: CancellationToken,
    ) -> Result<SignInOutcome, FacadeError> {
        let (attempt_id, attempt_cancel) = self.register_auth_attempt(&cancel)?;
        self.begin_sign_in_registered(attempt_id, attempt_cancel, apple_id, password, cancel)
            .await
    }

    fn register_auth_attempt(
        &self,
        cancel: &CancellationToken,
    ) -> Result<(u64, CancellationToken), FacadeError> {
        let _transition_guard = self
            .session_transition_lock
            .lock()
            .map_err(|_| FacadeError::Cancelled)?;
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }
        if self.session.summary().state == SessionStateKind::CleanupPending {
            return Err(FacadeError::CleanupPending);
        }
        Ok(self
            .auth_state
            .lock()
            .map_err(|_| FacadeError::Cancelled)?
            .begin_new())
    }

    async fn begin_sign_in_registered(
        &self,
        attempt_id: u64,
        attempt_cancel: CancellationToken,
        apple_id: &str,
        password: SecretPassword,
        cancel: CancellationToken,
    ) -> Result<SignInOutcome, FacadeError> {
        let mut flow_guard = self.auth_flow.lock().await;

        // Check caller cancellation and attempt currency BEFORE taking or mutating any
        // existing `PendingAuthFlow`, so a stale attempt that registered earlier and resumed
        // after a newer attempt published its 2FA flow can never cancel the newer flow.
        if cancel.is_cancelled() || !self.is_attempt_current(attempt_id, &attempt_cancel) {
            self.clear_attempt_if_matching(attempt_id);
            return Err(FacadeError::Cancelled);
        }

        if let Some(mut prev) = flow_guard.take() {
            prev.flow.cancel();
        }

        let mut flow = WebAuthFlow::new(Arc::clone(&self.auth_client));
        let req_cancel = CancellationToken::new();
        let begin_res = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                req_cancel.cancel();
                flow.cancel();
                self.clear_attempt_if_matching(attempt_id);
                return Err(FacadeError::Cancelled);
            }
            () = attempt_cancel.cancelled() => {
                req_cancel.cancel();
                flow.cancel();
                self.clear_attempt_if_matching(attempt_id);
                return Err(FacadeError::Cancelled);
            }
            res = flow.begin(apple_id, password, self.region, req_cancel.clone()) => res,
        };

        let outcome = match begin_res {
            Ok(outcome) => outcome,
            Err(err) => {
                flow.cancel();
                self.clear_attempt_if_matching(attempt_id);
                return Err(FacadeError::from(err));
            }
        };

        if cancel.is_cancelled() || !self.is_attempt_current(attempt_id, &attempt_cancel) {
            flow.cancel();
            self.clear_attempt_if_matching(attempt_id);
            return Err(FacadeError::Cancelled);
        }

        match outcome {
            AuthOutcome::NeedSecondFactor(challenge) => {
                *flow_guard = Some(PendingAuthFlow { attempt_id, flow });
                Ok(SignInOutcome::SecondFactorRequired {
                    attempt_id: AuthAttemptId::new(attempt_id),
                    challenge: challenge.into(),
                })
            }
            AuthOutcome::RecoveryRequired(reason) => {
                self.clear_attempt_if_matching(attempt_id);
                Ok(SignInOutcome::RecoveryRequired(reason))
            }
            AuthOutcome::Authenticated(seed) => {
                drop(flow_guard);
                let status =
                    self.establish_seed_for_attempt(*seed, attempt_id, &attempt_cancel, &cancel)?;
                Ok(SignInOutcome::Authenticated(status))
            }
        }
    }

    /// Explicitly requests an SMS 2FA code for a caller-chosen `phone_id` from the pending
    /// [`FacadeSecondFactorChallenge`] bound to `attempt_id`. Never auto-selects a phone.
    pub async fn request_sms_code(
        &self,
        attempt_id: AuthAttemptId,
        phone_id: u32,
        cancel: CancellationToken,
    ) -> Result<FacadeSecondFactorChallenge, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }

        let mut flow_guard = self.auth_flow.lock().await;
        let expected_id = attempt_id.as_u64();
        let attempt_cancel = match self.validate_pending_flow(&mut flow_guard, expected_id)? {
            Some(token) => token,
            None => return Err(FacadeError::Auth(icloud_auth::AuthError::InvalidState)),
        };

        let Some(pending) = flow_guard.as_mut() else {
            return Err(FacadeError::Auth(icloud_auth::AuthError::InvalidState));
        };

        let req_cancel = CancellationToken::new();
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                req_cancel.cancel();
                return Err(FacadeError::Cancelled);
            }
            () = attempt_cancel.cancelled() => {
                req_cancel.cancel();
                if let Some(mut stale) = flow_guard.take() {
                    stale.flow.cancel();
                }
                self.clear_attempt_if_matching(expected_id);
                return Err(FacadeError::Cancelled);
            }
            res = pending.flow.request_sms(phone_id, req_cancel.clone()) => res,
        };

        if !self.is_attempt_current(expected_id, &attempt_cancel) {
            if let Some(mut stale) = flow_guard.take() {
                stale.flow.cancel();
            }
            self.clear_attempt_if_matching(expected_id);
            return Err(FacadeError::Cancelled);
        }

        result
            .map(FacadeSecondFactorChallenge::from)
            .map_err(FacadeError::from)
    }

    /// Submits a 2FA verification code bound to the opaque [`AuthAttemptId`] returned by
    /// [`Self::begin_sign_in`].
    ///
    /// Atomically checks `attempt_id`, `attempt_cancel`, and `cancel` under
    /// `session_transition_lock` across `SessionHandle::establish`, preventing any late 2FA
    /// completion from committing after `logout()`, `cancel_sign_in()`, `switch_account_with_seed()`,
    /// or a newer `begin_sign_in()`.
    ///
    /// **External `CancellationToken` commit-point semantics (JNI/UI contract):** cancelling
    /// `cancel` before the pre-commit check blocks `SessionHandle::establish`; once the
    /// synchronous commit has started, a returned `Ok(SignInOutcome::Authenticated(_))` must be
    /// consumed by UI/JNI as an active session (never treated as cancelled without `logout()`).
    pub async fn verify_second_factor(
        &self,
        attempt_id: AuthAttemptId,
        code: &str,
        method: VerificationMethod,
        cancel: CancellationToken,
    ) -> Result<SignInOutcome, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }

        let mut flow_guard = self.auth_flow.lock().await;
        let expected_id = attempt_id.as_u64();
        let attempt_cancel = match self.validate_pending_flow(&mut flow_guard, expected_id)? {
            Some(token) => token,
            None => return Err(FacadeError::Auth(icloud_auth::AuthError::InvalidState)),
        };

        let Some(pending) = flow_guard.as_mut() else {
            return Err(FacadeError::Auth(icloud_auth::AuthError::InvalidState));
        };

        let req_cancel = CancellationToken::new();
        let verify_res = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                req_cancel.cancel();
                return Err(FacadeError::Cancelled);
            }
            () = attempt_cancel.cancelled() => {
                req_cancel.cancel();
                if let Some(mut stale) = flow_guard.take() {
                    stale.flow.cancel();
                }
                self.clear_attempt_if_matching(expected_id);
                return Err(FacadeError::Cancelled);
            }
            res = pending.flow.verify_code(code, method, req_cancel.clone()) => res,
        };

        if cancel.is_cancelled() || !self.is_attempt_current(expected_id, &attempt_cancel) {
            if let Some(mut stale) = flow_guard.take() {
                stale.flow.cancel();
            }
            self.clear_attempt_if_matching(expected_id);
            return Err(FacadeError::Cancelled);
        }

        let outcome = match verify_res {
            Ok(outcome) => outcome,
            Err(err) => {
                // Terminal auth failures clear the pending flow for this attempt only;
                // retryable code errors (`InvalidCode`) keep the 2FA challenge open.
                if !matches!(err, icloud_auth::AuthError::InvalidCode) {
                    if let Some(mut failed) = flow_guard.take() {
                        failed.flow.cancel();
                    }
                    self.clear_attempt_if_matching(expected_id);
                }
                return Err(FacadeError::from(err));
            }
        };

        match outcome {
            AuthOutcome::NeedSecondFactor(challenge) => Ok(SignInOutcome::SecondFactorRequired {
                attempt_id,
                challenge: challenge.into(),
            }),
            AuthOutcome::RecoveryRequired(reason) => {
                let _ = flow_guard.take();
                self.clear_attempt_if_matching(expected_id);
                Ok(SignInOutcome::RecoveryRequired(reason))
            }
            AuthOutcome::Authenticated(seed) => {
                let _ = flow_guard.take();
                drop(flow_guard);
                let status =
                    self.establish_seed_for_attempt(*seed, expected_id, &attempt_cancel, &cancel)?;
                Ok(SignInOutcome::Authenticated(status))
            }
        }
    }

    /// Establishes (or switches to) an authenticated session from a validated [`SessionSeed`].
    ///
    /// - Rejects region mismatches (`RegionMismatch`) and invalid `ckdatabasews` endpoints
    ///   (`InvalidEndpoint`) fail-closed **before** mutating session state.
    /// - `SessionStoreError::WriteFailed` (known-no-commit) leaves any previously active
    ///   session and lifecycle state intact.
    /// - `SessionStoreError::CommitUncertain` immediately invalidates auth/lifecycle state,
    ///   cancels all in-flight operations, and transitions to `CleanupPending` without
    ///   publishing the new seed.
    /// - On success, atomically cancels any pending auth attempt, cancels prior-generation
    ///   work, clears cached [`crate::MediaHandle`]s, and installs the new binding from an
    ///   atomic [`ActiveSessionSnapshot`].
    pub fn establish_seed(&self, seed: SessionSeed) -> Result<FacadeSessionStatus, FacadeError> {
        self.validate_seed_endpoints(&seed)?;

        let _transition_guard = self
            .session_transition_lock
            .lock()
            .map_err(|_| FacadeError::SessionInvalidated)?;

        let summary = match self.session.establish(seed) {
            Ok(summary) => summary,
            Err(err) => {
                if matches!(
                    err,
                    SessionError::Storage(SessionStoreError::CommitUncertain)
                        | SessionError::CleanupPending
                ) && self.session.summary().state == SessionStateKind::CleanupPending
                {
                    self.cancel_sign_in_locked();
                    if let Ok(mut guard) = self.lifecycle.lock() {
                        guard.invalidate_current();
                    }
                }
                return Err(FacadeError::from(err));
            }
        };

        self.cancel_sign_in_locked();
        let snapshot = self.session.active_snapshot()?;
        if let Ok(mut guard) = self.lifecycle.lock() {
            let _ = guard.install_binding(snapshot.binding);
        }

        Ok(FacadeSessionStatus {
            summary,
            auth_in_progress: false,
        })
    }

    /// Explicitly switches the active account/session to a new [`SessionSeed`], cancelling all
    /// in-flight operations and invalidating all cached media handles for the previous account.
    pub fn switch_account_with_seed(
        &self,
        seed: SessionSeed,
    ) -> Result<FacadeSessionStatus, FacadeError> {
        self.establish_seed(seed)
    }

    /// Restores a previously persisted session via staged `/setup/ws/1/validate` verification
    /// and installs its binding via a guarded monotonic lifecycle update from an atomic
    /// [`ActiveSessionSnapshot`].
    ///
    /// **First-APK cold-start policy:** Cold start must **not** call `restore_session`
    /// automatically; cold start verifies cleanup (`CleanupPending` -> `retry_cleanup()`)
    /// before allowing explicit user-initiated sign-in.
    pub async fn restore_session(
        &self,
        cancel: CancellationToken,
    ) -> Result<FacadeSessionStatus, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }
        let summary = match self.session.restore_from_store(cancel).await {
            Ok(summary) => summary,
            Err(err) => {
                // Only invalidate lifecycle/auth if `SessionHandle` is actually in CleanupPending
                // (never let a stale restore error clobber a newer Active session or auth attempt).
                if matches!(
                    err,
                    SessionError::Storage(SessionStoreError::CommitUncertain)
                ) {
                    let _transition_guard = self
                        .session_transition_lock
                        .lock()
                        .map_err(|_| FacadeError::SessionInvalidated)?;
                    if self.session.summary().state == SessionStateKind::CleanupPending {
                        self.cancel_sign_in_locked();
                        if let Ok(mut guard) = self.lifecycle.lock() {
                            guard.invalidate_current();
                        }
                    }
                }
                return Err(FacadeError::from(err));
            }
        };

        let _transition_guard = self
            .session_transition_lock
            .lock()
            .map_err(|_| FacadeError::SessionInvalidated)?;

        let snapshot = self.session.active_snapshot()?;
        if snapshot.summary.generation != summary.generation {
            return Err(FacadeError::SessionInvalidated);
        }
        if let Ok(mut guard) = self.lifecycle.lock() {
            guard
                .install_binding(snapshot.binding)
                .map_err(|r| r.into_facade_error())?;
        }

        Ok(FacadeSessionStatus {
            summary: snapshot.summary,
            auth_in_progress: self
                .auth_state
                .lock()
                .map(|g| g.is_in_progress())
                .unwrap_or(false),
        })
    }

    /// Runs a single-flight `/setup/ws/1/validate` refresh on the active session.
    ///
    /// Routine cookie or endpoint rotation preserves `generation`; confirmed expiration or
    /// invalidation cancels ONLY the binding that was active when `refresh_session` started
    /// (`invalidate_if_matching`), never a newer session or auth attempt established concurrently.
    pub async fn refresh_session(
        &self,
        cancel: CancellationToken,
    ) -> Result<FacadeSessionStatus, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }
        let captured_binding = self.session.active_binding();

        match self.session.refresh(cancel).await {
            Ok(summary) => Ok(FacadeSessionStatus {
                summary,
                auth_in_progress: self
                    .auth_state
                    .lock()
                    .map(|g| g.is_in_progress())
                    .unwrap_or(false),
            }),
            Err(err) => {
                if matches!(
                    err,
                    SessionError::SessionExpired
                        | SessionError::SessionInvalidated
                        | SessionError::CleanupPending
                        | SessionError::NotAuthenticated
                        | SessionError::Storage(SessionStoreError::CommitUncertain)
                        | SessionError::Storage(SessionStoreError::CleanupFailed)
                ) {
                    let _transition_guard = self
                        .session_transition_lock
                        .lock()
                        .map_err(|_| FacadeError::SessionInvalidated)?;
                    if let Some(ref binding) = captured_binding
                        && let Ok(mut guard) = self.lifecycle.lock()
                    {
                        guard.invalidate_if_matching(binding);
                    }
                    if matches!(
                        err,
                        SessionError::Storage(SessionStoreError::CommitUncertain)
                    ) && self.session.summary().state == SessionStateKind::CleanupPending
                    {
                        self.cancel_sign_in_locked();
                    }
                }
                Err(FacadeError::from(err))
            }
        }
    }

    /// Signs out of the active session atomically with respect to concurrent `establish_seed`
    /// and `begin_sign_in`:
    /// 1. Under `session_transition_lock` (never held across `.await`), cancels any in-flight
    ///    auth attempt, clears facade lifecycle/media handles, and synchronously executes
    ///    [`SessionHandle::begin_logout_local`] so `SessionHandle` is already in `CleanupPending`
    ///    with local secrets cleared before `session_transition_lock` is released.
    /// 2. Outside all `std::sync::Mutex` locks, awaits [`SessionHandle::finish_logout`].
    pub async fn logout(&self, cancel: CancellationToken) -> Result<(), FacadeError> {
        let pending = {
            let _transition_guard = self
                .session_transition_lock
                .lock()
                .map_err(|_| FacadeError::SessionInvalidated)?;
            self.cancel_sign_in_locked();
            if let Ok(mut guard) = self.lifecycle.lock() {
                guard.invalidate_current();
            }
            self.session.begin_logout_local()?
        };
        self.session
            .finish_logout(pending, cancel)
            .await
            .map_err(FacadeError::from)
    }

    /// Retries a pending durable logout cleanup when in `CleanupPending`.
    pub fn retry_cleanup(&self) -> Result<FacadeSessionStatus, FacadeError> {
        let _transition_guard = self
            .session_transition_lock
            .lock()
            .map_err(|_| FacadeError::SessionInvalidated)?;
        self.cancel_sign_in_locked();
        if let Ok(mut guard) = self.lifecycle.lock() {
            guard.invalidate_current();
        }
        self.session.retry_cleanup()?;
        Ok(self.status())
    }

    // -------------------------------------------------------------------------
    // Read-only iCloud Photos operations (lifecycle-bound, JNI-safe outputs)
    // -------------------------------------------------------------------------

    /// Op 2: Checks whether `PrimarySync` exists (`POST zones/list`).
    pub async fn check_primary_zone(
        &self,
        cancel: CancellationToken,
    ) -> Result<ZoneStatus, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let res = op.service.check_primary_zone(cancel.clone()).await;
        self.finalize_op(op, &cancel, res, |zone, _| zone)
    }

    /// Op 3: Fetches one paginated library page (`records/query`) and projects signed URLs into
    /// generation-bound opaque [`crate::MediaHandle`]s.
    pub async fn fetch_library_page(
        &self,
        req: LibraryPageRequest,
        cancel: CancellationToken,
    ) -> Result<FacadePhotoPage, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let binding = op.binding.clone();
        let res = op.service.fetch_library_page(req, cancel.clone()).await;
        self.finalize_op(op, &cancel, res, |page, registry| {
            project_photo_page(page, &binding, registry)
        })
    }

    /// Op 4: Fetches one incremental delta page (`records/changes`).
    pub async fn fetch_changes(
        &self,
        req: ChangesRequest,
        cancel: CancellationToken,
    ) -> Result<FacadePhotoChangesPage, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let binding = op.binding.clone();
        let res = op.service.fetch_changes(req, cancel.clone()).await;
        self.finalize_op(op, &cancel, res, |page, registry| {
            project_changes_page(page, &binding, registry)
        })
    }

    /// Op 5: Refreshes signed CDN URLs for a batch of `CPLMaster` record names (`records/lookup`)
    /// and returns opaque generation-bound [`crate::MediaHandle`]s.
    pub async fn refresh_asset_urls(
        &self,
        req: RefreshUrlsRequest,
        cancel: CancellationToken,
    ) -> Result<FacadeRefreshUrlsResult, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let binding = op.binding.clone();
        let res = op.service.refresh_asset_urls(req, cancel.clone()).await;
        self.finalize_op(op, &cancel, res, |refreshed, registry| {
            project_refresh_urls(refreshed, &binding, registry)
        })
    }

    /// Op 8a: Fetches one paginated Recently Deleted page.
    pub async fn fetch_recently_deleted_page(
        &self,
        req: RecentlyDeletedPageRequest,
        cancel: CancellationToken,
    ) -> Result<FacadePhotoPage, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let binding = op.binding.clone();
        let res = op
            .service
            .fetch_recently_deleted_page(req, cancel.clone())
            .await;
        self.finalize_op(op, &cancel, res, |page, registry| {
            project_photo_page(page, &binding, registry)
        })
    }

    /// Op 8b: Bounded ID sweep of Recently Deleted items.
    pub async fn fetch_recently_deleted_ids(
        &self,
        start_continuation_marker: Option<String>,
        pagination: Option<PaginationLimits>,
        cancel: CancellationToken,
    ) -> Result<RecentlyDeletedIds, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let res = op
            .service
            .fetch_recently_deleted_ids(start_continuation_marker, pagination, cancel.clone())
            .await;
        self.finalize_op(op, &cancel, res, |ids, _| ids)
    }

    /// Op 9: Enumerates user albums and folders with bounded pagination.
    pub async fn fetch_albums(
        &self,
        pagination: Option<PaginationLimits>,
        cancel: CancellationToken,
    ) -> Result<Vec<FacadeAlbum>, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let res = op.service.fetch_albums(pagination, cancel.clone()).await;
        self.finalize_op(op, &cancel, res, |albums, _| {
            albums.into_iter().map(project_album).collect()
        })
    }

    /// Op 10: Fetches one paginated album membership page (`CPLContainerRelationLiveByAssetDate`).
    pub async fn fetch_album_assets(
        &self,
        req: AlbumAssetsRequest,
        cancel: CancellationToken,
    ) -> Result<FacadeAlbumAssetsPage, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let binding = op.binding.clone();
        let res = op.service.fetch_album_assets(req, cancel.clone()).await;
        self.finalize_op(op, &cancel, res, |page, registry| {
            project_album_assets_page(page, &binding, registry)
        })
    }

    /// Op 11: Fetches one paginated smart album or hidden album page.
    pub async fn fetch_smart_album_page(
        &self,
        req: SmartAlbumPageRequest,
        cancel: CancellationToken,
    ) -> Result<FacadePhotoPage, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let binding = op.binding.clone();
        let res = op.service.fetch_smart_album_page(req, cancel.clone()).await;
        self.finalize_op(op, &cancel, res, |page, registry| {
            project_photo_page(page, &binding, registry)
        })
    }

    /// Op 13: Fetches library and smart-album counts (`HyperionIndexCountLookup`).
    pub async fn fetch_counts(
        &self,
        req: CountsRequest,
        cancel: CancellationToken,
    ) -> Result<LibraryCounts, FacadeError> {
        let op = self.prepare_photos_op(&cancel)?;
        let res = op.service.fetch_counts(req, cancel.clone()).await;
        self.finalize_op(op, &cancel, res, |counts, _| counts)
    }

    /// Op 14: Streams a signed CDN media resource identified by an opaque [`crate::MediaHandle`]
    /// in strict `CookieFree` scope into a concrete, non-reentrant [`BoundedMediaDestination`].
    ///
    /// - Resolves the [`crate::MediaHandle`] only if it belongs to the currently active
    ///   `(dsid, generation)` binding; stale/cross-generation/post-logout handles fail closed
    ///   without making any network call or creating any staged file.
    /// - Final local publication (`Bytes` move or atomic `fs::rename`) runs under a scoped
    ///   `PublishPermit` serialized against `logout`, `401`/`421` revocation, and account switch;
    ///   streaming and flushing never hold `PublishPermit`.
    /// - Previously published files are not retroactively deleted on a subsequent logout;
    ///   generation-scoped cleanup is owned by platform integration using
    ///   [`FacadeMediaDownloadResult::generation`].
    pub async fn download_media(
        &self,
        req: FacadeMediaDownloadRequest,
        destination: BoundedMediaDestination,
        cancel: CancellationToken,
    ) -> Result<FacadeMediaDownloadResult, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }

        let op = self.prepare_photos_op(&cancel)?;

        let signed_url = {
            let guard = self.lifecycle.lock().map_err(|_| FacadeError::Cancelled)?;
            if guard.active_binding.as_ref() != Some(&op.binding) {
                return Err(FacadeError::SessionInvalidated);
            }
            if req.handle.generation() != op.binding.generation() {
                return Err(FacadeError::SessionInvalidated);
            }
            match guard.media_handles.resolve(req.handle, &op.binding) {
                Some(url) => url,
                None => return Err(FacadeError::StaleMediaHandle),
            }
        };

        let sink = FacadeMediaSink::new(
            destination,
            self.session.clone(),
            Arc::clone(&self.lifecycle),
            op.binding.clone(),
            cancel.clone(),
            op.binding_cancel.clone(),
            op.abort_recorder.clone(),
        )?;

        let media_req = MediaDownloadRequest {
            url: signed_url,
            size_class: req.size_class,
            expected_kind: req.expected_kind,
            range: req.range,
            max_bytes_override: req.max_bytes_override,
        };

        let generation = op.binding.generation();
        match op
            .service
            .download_media(media_req, cancel.clone(), sink)
            .await
        {
            Ok(dl) => Ok(FacadeMediaDownloadResult {
                generation,
                media: dl.output,
                status: dl.status,
                bytes_written: dl.bytes_written,
                content_type: dl.content_type,
                content_range: dl.content_range,
                detected_magic: dl.detected_magic,
            }),
            Err(photos_err) => self.map_op_error(op, &cancel, photos_err),
        }
    }

    // -------------------------------------------------------------------------
    // Internal auth-attempt & lifecycle binding helpers
    // -------------------------------------------------------------------------

    fn validate_seed_endpoints(&self, seed: &SessionSeed) -> Result<(), FacadeError> {
        if seed.region != self.region {
            return Err(FacadeError::RegionMismatch);
        }
        if let Some(ref ck_url) = seed.endpoints.ck_database {
            PhotosServiceContext::new(
                seed.region,
                ck_url.url().as_str(),
                seed.dsid.as_str(),
                &seed.client_id,
            )
            .map_err(|_| FacadeError::InvalidEndpoint)?;
        }
        Ok(())
    }

    fn is_attempt_current(&self, attempt_id: u64, attempt_cancel: &CancellationToken) -> bool {
        if attempt_cancel.is_cancelled() {
            return false;
        }
        self.auth_state
            .lock()
            .ok()
            .and_then(|g| g.active_cancel_for(attempt_id))
            .is_some()
    }

    fn clear_attempt_if_matching(&self, attempt_id: u64) {
        if let Ok(mut guard) = self.auth_state.lock() {
            guard.clear_if_matching(attempt_id);
        }
    }

    fn validate_pending_flow(
        &self,
        flow_guard: &mut Option<PendingAuthFlow<A>>,
        expected_attempt_id: u64,
    ) -> Result<Option<CancellationToken>, FacadeError> {
        let Some(pending) = flow_guard.as_ref() else {
            return Ok(None);
        };
        if pending.attempt_id != expected_attempt_id {
            return Err(FacadeError::Cancelled);
        }
        let active_cancel = self
            .auth_state
            .lock()
            .ok()
            .and_then(|g| g.active_cancel_for(expected_attempt_id));
        match active_cancel {
            Some(cancel) => Ok(Some(cancel)),
            None => {
                if let Some(mut stale) = flow_guard.take() {
                    stale.flow.cancel();
                }
                Err(FacadeError::Cancelled)
            }
        }
    }

    /// Linearizes `attempt_id`, `attempt_cancel`, external `caller_cancel`, and
    /// `SessionHandle::establish` under `session_transition_lock` (held ONLY across the
    /// synchronous commit, never across `.await`).
    ///
    /// Because `begin_sign_in`, `cancel_sign_in`, `establish_seed`, and `logout` all acquire
    /// `session_transition_lock`, no newer login, cancel, or logout can complete while this
    /// attempt is committing its seed, and a `CommitUncertain` clears ONLY `attempt_id`.
    fn establish_seed_for_attempt(
        &self,
        seed: SessionSeed,
        attempt_id: u64,
        attempt_cancel: &CancellationToken,
        caller_cancel: &CancellationToken,
    ) -> Result<FacadeSessionStatus, FacadeError> {
        if let Err(err) = self.validate_seed_endpoints(&seed) {
            self.clear_attempt_if_matching(attempt_id);
            return Err(err);
        }

        let _transition_guard = self
            .session_transition_lock
            .lock()
            .map_err(|_| FacadeError::SessionInvalidated)?;

        // Linearizable pre-commit check under `session_transition_lock`:
        // verifies external `caller_cancel`, per-attempt `attempt_cancel`, and `attempt_id`.
        {
            let auth_guard = self.auth_state.lock().map_err(|_| FacadeError::Cancelled)?;
            if caller_cancel.is_cancelled()
                || attempt_cancel.is_cancelled()
                || auth_guard.active_cancel_for(attempt_id).is_none()
            {
                drop(auth_guard);
                self.clear_attempt_if_matching(attempt_id);
                return Err(FacadeError::Cancelled);
            }
        }

        let summary = match self.session.establish(seed) {
            Ok(summary) => {
                self.clear_attempt_if_matching(attempt_id);
                summary
            }
            Err(err) => {
                self.clear_attempt_if_matching(attempt_id);
                if matches!(
                    err,
                    SessionError::Storage(SessionStoreError::CommitUncertain)
                        | SessionError::CleanupPending
                ) && self.session.summary().state == SessionStateKind::CleanupPending
                    && let Ok(mut guard) = self.lifecycle.lock()
                {
                    guard.invalidate_current();
                }
                return Err(FacadeError::from(err));
            }
        };

        let snapshot = self.session.active_snapshot()?;
        if let Ok(mut guard) = self.lifecycle.lock() {
            let _ = guard.install_binding(snapshot.binding);
        }

        Ok(FacadeSessionStatus {
            summary,
            auth_in_progress: false,
        })
    }

    /// Captures a single atomic [`ActiveSessionSnapshot`] (`summary`, `binding`, `endpoints`,
    /// `client_id`) and installs the binding with a monotonic generation guard at operation start.
    fn prepare_photos_op(
        &self,
        cancel: &CancellationToken,
    ) -> Result<PreparedPhotosOp, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }

        let snapshot: ActiveSessionSnapshot = self.session.active_snapshot()?;
        if snapshot.summary.region != self.region {
            return Err(FacadeError::RegionMismatch);
        }

        let ck_url = snapshot
            .endpoints
            .ck_database
            .ok_or(FacadeError::PhotosEndpointUnavailable)?;

        let binding_cancel = {
            let mut guard = self
                .lifecycle
                .lock()
                .map_err(|_| FacadeError::SessionInvalidated)?;
            guard
                .install_binding(snapshot.binding.clone())
                .map_err(|r| r.into_facade_error())?
        };

        let context = PhotosServiceContext::new(
            self.region,
            ck_url.url().as_str(),
            snapshot.binding.dsid().as_str(),
            snapshot.client_id,
        )
        .map_err(|err| match err {
            PhotosError::Policy(icloud_policy::Violation::WrongRegion) => {
                FacadeError::RegionMismatch
            }
            _ => FacadeError::InvalidEndpoint,
        })?;

        let abort_recorder = AbortRecorder::new();
        let transport = SessionBoundPhotosTransport::new(
            self.region,
            snapshot.binding.clone(),
            self.session.clone(),
            Arc::clone(&self.media_client),
            Arc::clone(&self.lifecycle),
            binding_cancel.clone(),
            abort_recorder.clone(),
        );

        let service = PhotosService::new(
            context,
            Arc::new(transport),
            self.limits.photos,
            self.limits.media,
        )?;

        Ok(PreparedPhotosOp {
            binding: snapshot.binding,
            binding_cancel,
            abort_recorder,
            service,
        })
    }

    fn map_op_error<U>(
        &self,
        op: PreparedPhotosOp,
        cancel: &CancellationToken,
        photos_err: PhotosError,
    ) -> Result<U, FacadeError> {
        if let Some(reason) = op.abort_recorder.take() {
            return Err(reason.into_facade_error());
        }
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }
        if let Err(reason) = verify_binding_current(
            &self.session,
            &self.lifecycle,
            &op.binding,
            &op.binding_cancel,
        ) {
            return Err(reason.into_facade_error());
        }
        Err(FacadeError::from(photos_err))
    }

    /// Linearizes JSON result projection and `MediaHandleRegistry` publication against
    /// `logout`, `401`/`421` revocation, and account switch via a scoped `PublishPermit`.
    fn finalize_op<T, U, F>(
        &self,
        op: PreparedPhotosOp,
        cancel: &CancellationToken,
        result: Result<T, PhotosError>,
        project: F,
    ) -> Result<U, FacadeError>
    where
        F: FnOnce(T, &mut MediaHandleRegistry) -> U,
    {
        match result {
            Err(photos_err) => self.map_op_error(op, cancel, photos_err),
            Ok(value) => {
                if let Some(reason) = op.abort_recorder.take() {
                    return Err(reason.into_facade_error());
                }

                let _permit = match self.session.acquire_publish_permit(&op.binding, cancel) {
                    Ok(permit) => permit,
                    Err(session_err) => {
                        if !matches!(session_err, SessionError::Cancelled)
                            && let Ok(mut guard) = self.lifecycle.lock()
                        {
                            guard.invalidate_if_matching(&op.binding);
                        }
                        return Err(map_permit_error(session_err).into_facade_error());
                    }
                };

                // Lock order: publish_gate (held by _permit) -> FacadeLifecycleState.
                let mut guard = self
                    .lifecycle
                    .lock()
                    .map_err(|_| FacadeError::SessionInvalidated)?;
                if op.binding_cancel.is_cancelled()
                    || guard.active_binding.as_ref() != Some(&op.binding)
                {
                    return Err(FacadeError::SessionInvalidated);
                }
                Ok(project(value, &mut guard.media_handles))
            }
        }
    }
}

impl<A, C, M, St> fmt::Debug for AccountPhotosFacade<A, C, M, St>
where
    C: SessionHttpClient,
    St: SessionStore,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let auth_in_progress = self
            .auth_state
            .lock()
            .map(|g| g.is_in_progress())
            .unwrap_or(false);
        let status = FacadeSessionStatus {
            summary: self.session.summary(),
            auth_in_progress,
        };
        f.debug_struct("AccountPhotosFacade")
            .field("region", &self.region)
            .field("status", &status)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

struct PreparedPhotosOp {
    binding: SessionBinding,
    binding_cancel: CancellationToken,
    abort_recorder: AbortRecorder,
    service: PhotosService,
}

// -----------------------------------------------------------------------------
// Projection from internal `icloud-photos` domain types to JNI-safe DTOs
// (replaces all `SignedMediaUrl`s with opaque generation-bound `MediaHandle`s)
// -----------------------------------------------------------------------------

fn project_master(
    master: MasterPayload,
    binding: &SessionBinding,
    registry: &mut MediaHandleRegistry,
) -> FacadeMasterPayload {
    FacadeMasterPayload {
        item_type: master.item_type,
        width: master.width,
        height: master.height,
        size_bytes: master.size_bytes,
        video_compl_size_bytes: master.video_compl_size_bytes,
        original_orientation: master.original_orientation,
        thumb_handle: master
            .thumb_url
            .map(|u| registry.insert(binding, MediaVariant::Thumbnail, u)),
        med_handle: master
            .med_url
            .map(|u| registry.insert(binding, MediaVariant::Medium, u)),
        original_handle: master
            .original_url
            .map(|u| registry.insert(binding, MediaVariant::Original, u)),
        video_compl_handle: master
            .video_compl_url
            .map(|u| registry.insert(binding, MediaVariant::VideoComplement, u)),
    }
}

fn project_photo_item(
    item: PhotoItem,
    binding: &SessionBinding,
    registry: &mut MediaHandleRegistry,
) -> FacadePhotoItem {
    FacadePhotoItem {
        id: item.id,
        master_id: item.master_id,
        filename: item.filename,
        asset_date_ms: item.asset_date_ms,
        added_date_ms: item.added_date_ms,
        is_favorite: item.is_favorite,
        is_hidden: item.is_hidden,
        is_deleted: item.is_deleted,
        date_expunged_ms: item.date_expunged_ms,
        duration: item.duration,
        orientation: item.orientation,
        media_type: item.media_type,
        master: item.master.map(|m| project_master(m, binding, registry)),
        record_change_tag: item.record_change_tag,
        faces_metadata: item.faces_metadata,
        location_metadata: item.location_metadata,
    }
}

fn project_photo_page(
    page: PhotoPage,
    binding: &SessionBinding,
    registry: &mut MediaHandleRegistry,
) -> FacadePhotoPage {
    FacadePhotoPage {
        generation: binding.generation(),
        photos: page
            .photos
            .into_iter()
            .map(|item| project_photo_item(item, binding, registry))
            .collect(),
        deleted_ids: page.deleted_ids,
        continuation_marker: page.continuation_marker,
        has_more: page.has_more,
        sync_token: page.sync_token,
    }
}

fn project_changes_page(
    page: PhotoChangesPage,
    binding: &SessionBinding,
    registry: &mut MediaHandleRegistry,
) -> FacadePhotoChangesPage {
    FacadePhotoChangesPage {
        generation: binding.generation(),
        photos: page
            .photos
            .into_iter()
            .map(|item| project_photo_item(item, binding, registry))
            .collect(),
        deleted_ids: page.deleted_ids,
        sync_token: page.sync_token,
        more_coming: page.more_coming,
    }
}

fn project_refreshed_urls(
    urls: RefreshedUrls,
    binding: &SessionBinding,
    registry: &mut MediaHandleRegistry,
) -> FacadeRefreshedMediaHandles {
    FacadeRefreshedMediaHandles {
        thumb_handle: urls
            .thumb_url
            .map(|u| registry.insert(binding, MediaVariant::Thumbnail, u)),
        med_handle: urls
            .med_url
            .map(|u| registry.insert(binding, MediaVariant::Medium, u)),
        original_handle: urls
            .original_url
            .map(|u| registry.insert(binding, MediaVariant::Original, u)),
        video_compl_handle: urls
            .video_compl_url
            .map(|u| registry.insert(binding, MediaVariant::VideoComplement, u)),
        video_compl_size_bytes: urls.video_compl_size_bytes,
    }
}

fn project_refresh_urls(
    result: RefreshUrlsResult,
    binding: &SessionBinding,
    registry: &mut MediaHandleRegistry,
) -> FacadeRefreshUrlsResult {
    let mut handles = BTreeMap::new();
    for (master_id, urls) in result.urls {
        handles.insert(master_id, project_refreshed_urls(urls, binding, registry));
    }
    FacadeRefreshUrlsResult {
        generation: binding.generation(),
        handles,
        record_errors: result.record_errors,
    }
}

fn project_album(album: PhotoAlbum) -> FacadeAlbum {
    FacadeAlbum {
        id: album.id,
        name: album.name,
        kind: album.kind,
        parent_id: album.parent_id,
        position: album.position,
        sort_type: album.sort_type,
        sort_ascending: album.sort_ascending,
        imported_by_bundle: album.imported_by_bundle,
        record_change_tag: album.record_change_tag,
    }
}

fn project_album_relation(rel: PhotoAlbumRelation) -> FacadeAlbumRelation {
    FacadeAlbumRelation {
        record_name: rel.record_name,
        album_id: rel.album_id,
        asset_id: rel.asset_id,
        position: rel.position,
        is_key_asset: rel.is_key_asset,
        record_change_tag: rel.record_change_tag,
    }
}

fn project_album_assets_page(
    page: AlbumAssetsPage,
    binding: &SessionBinding,
    registry: &mut MediaHandleRegistry,
) -> FacadeAlbumAssetsPage {
    FacadeAlbumAssetsPage {
        generation: binding.generation(),
        photos: page
            .photos
            .into_iter()
            .map(|item| project_photo_item(item, binding, registry))
            .collect(),
        relations: page
            .relations
            .into_iter()
            .map(project_album_relation)
            .collect(),
        deleted_ids: page.deleted_ids,
        continuation_marker: page.continuation_marker,
        has_more: page.has_more,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use bytes::Bytes;
    use icloud_auth::{AuthHeaderSnapshot, AuthHttpFuture, AuthHttpResponse};
    use icloud_photos::{BoxFuture, MediaRequest, MediaStreamResponse};
    use icloud_policy::RequestScope;
    use icloud_session::{InMemorySessionStore, SessionHttpFuture, SessionHttpResponse};
    use icloud_transport::{AuthEndpoint, AuthRequest, Request, SecretValue, TransportError};

    use super::*;

    struct ScriptedAuth {
        auth_responses: Mutex<VecDeque<Result<AuthHttpResponse, TransportError>>>,
        session_responses: Mutex<VecDeque<Result<SessionHttpResponse, TransportError>>>,
    }

    impl AuthHttpClient for ScriptedAuth {
        fn send_auth<'a>(&'a self, _request: AuthRequest) -> AuthHttpFuture<'a> {
            let next = self
                .auth_responses
                .lock()
                .ok()
                .and_then(|mut q| q.pop_front())
                .unwrap_or(Err(TransportError::ProtocolError));
            Box::pin(async move { next })
        }

        fn send_session<'a>(&'a self, _request: Request) -> SessionHttpFuture<'a> {
            let next = self
                .session_responses
                .lock()
                .ok()
                .and_then(|mut q| q.pop_front())
                .unwrap_or(Err(TransportError::ProtocolError));
            Box::pin(async move { next })
        }
    }

    struct UnusedSessionClient;
    impl SessionHttpClient for UnusedSessionClient {
        fn send<'a>(&'a self, _request: Request) -> SessionHttpFuture<'a> {
            Box::pin(async move { Err(TransportError::ProtocolError) })
        }
    }

    struct UnusedMediaClient;
    impl MediaHttpClient for UnusedMediaClient {
        fn send_cookie_free_media(
            &self,
            _req: MediaRequest,
        ) -> BoxFuture<'_, Result<MediaStreamResponse, PhotosError>> {
            Box::pin(async move { Err(PhotosError::Cancelled) })
        }
    }

    #[tokio::test]
    async fn stale_pre_registered_begin_attempt_does_not_clobber_newer_pending_2fa_flow()
    -> Result<(), Box<dyn std::error::Error>> {
        let auth_client = Arc::new(ScriptedAuth {
            auth_responses: Mutex::new(
                vec![
                    // Attempt B begin(): SignInInit -> SignInComplete(409) -> AuthOptions -> TriggerTrustedDevicePush
                    Ok(AuthHttpResponse {
                        status: 200,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot::default(),
                        body: Bytes::from_static(
                            br#"{"iteration":100,"salt":"MDEyMzQ1Njc4OWFiY2RlZg==","protocol":"s2k","b":"EtaH","c":"c-b"}"#,
                        ),
                    }),
                    Ok(AuthHttpResponse {
                        status: 409,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot {
                            scnt: Some(SecretValue::new("scnt-b")?),
                            apple_id_session_id: Some(SecretValue::new("sid-b")?),
                            ..AuthHeaderSnapshot::default()
                        },
                        body: Bytes::from_static(br#"{"authType":"hsa2"}"#),
                    }),
                    Ok(AuthHttpResponse {
                        status: 200,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot::default(),
                        body: Bytes::from_static(
                            br#"{"phoneNumberVerification":{"trustedPhoneNumbers":[]},"trustedDeviceCount":1}"#,
                        ),
                    }),
                    Ok(AuthHttpResponse {
                        status: 202,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot::default(),
                        body: Bytes::new(),
                    }),
                    // Attempt B verify_second_factor(): VerifyTrustedDeviceCode -> TrustBrowser
                    Ok(AuthHttpResponse {
                        status: 204,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot::default(),
                        body: Bytes::new(),
                    }),
                    Ok(AuthHttpResponse {
                        status: 204,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot {
                            apple_session_token: Some(SecretValue::new("ds-sess-b")?),
                            apple_twosv_trust_token: Some(SecretValue::new("trust-b")?),
                            ..AuthHeaderSnapshot::default()
                        },
                        body: Bytes::new(),
                    }),
                ]
                .into(),
            ),
            session_responses: Mutex::new(
                vec![Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: Some("application/json".to_owned()),
                    retry_after_secs: None,
                    set_cookies: vec![
                        SecretValue::new(
                            "X-APPLE-WEBAUTH-TOKEN=tok-b; Domain=.icloud.com; Path=/; Secure",
                        )?,
                        SecretValue::new(
                            "X-APPLE-WEBAUTH-HSA-TRUST=hsa-b; Domain=.icloud.com; Path=/; Secure",
                        )?,
                        SecretValue::new(
                            "X-APPLE-WEBAUTH-PCS-CloudKit=pcs-b; Domain=.icloud.com; Path=/; Secure",
                        )?,
                    ],
                    body: Bytes::from_static(
                        br#"{"dsInfo":{"dsid":"9990502","hsaVersion":2},"webservices":{"ckdatabasews":{"url":"https://p42-ckdatabasews.icloud.com:443"}}}"#,
                    ),
                })]
                .into(),
            ),
        });

        let store = Arc::new(InMemorySessionStore::new());
        let session = SessionHandle::new(Region::Global, Arc::new(UnusedSessionClient), store)?;
        let facade = AccountPhotosFacade::from_parts(
            Region::Global,
            auth_client,
            session,
            Arc::new(UnusedMediaClient),
            FacadeLimits::default(),
        )?;

        // 1. Attempt A registers and pauses BEFORE acquiring `auth_flow.lock().await`.
        let cancel_a = CancellationToken::new();
        let (attempt_a_id, attempt_a_cancel) = facade.register_auth_attempt(&cancel_a)?;

        // 2. Attempt B registers a newer attempt and publishes its `PendingAuthFlow`.
        let outcome_b = facade
            .begin_sign_in(
                "user-b@icloud.com",
                SecretPassword::new("pw-b")?,
                CancellationToken::new(),
            )
            .await?;
        let attempt_b_id = match outcome_b {
            SignInOutcome::SecondFactorRequired { attempt_id, .. } => attempt_id,
            other => {
                return Err(format!("expected SecondFactorRequired for B, got {other:?}").into());
            }
        };
        assert_ne!(attempt_a_id, attempt_b_id.as_u64());

        // 3. Stale Attempt A resumes and acquires `auth_flow.lock().await`:
        //    MUST fail closed with Cancelled WITHOUT taking or cancelling Attempt B's flow!
        let stale_res = facade
            .begin_sign_in_registered(
                attempt_a_id,
                attempt_a_cancel,
                "user-a@icloud.com",
                SecretPassword::new("pw-a")?,
                cancel_a,
            )
            .await;
        assert_eq!(stale_res, Err(FacadeError::Cancelled));

        // 4. Attempt B's pending 2FA flow MUST still be intact and able to verify & establish!
        let verified_b = facade
            .verify_second_factor(
                attempt_b_id,
                "123456",
                VerificationMethod::TrustedDevice,
                CancellationToken::new(),
            )
            .await?;
        assert!(matches!(verified_b, SignInOutcome::Authenticated(_)));
        assert_eq!(facade.status().summary.state, SessionStateKind::Active);
        assert_eq!(facade.status().summary.generation, 1);

        let _ = AuthEndpoint::SignInInit;
        Ok(())
    }
}
