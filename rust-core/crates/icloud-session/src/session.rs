//! Concurrency-safe, owned iCloud account/session state machine.
//!
//! Design invariants:
//! - No global mutable session pointer; callers own [`SessionHandle`] values and multiple
//!   isolated sessions/accounts may coexist in the same process.
//! - Region selection is explicit (`Region::Global` or `Region::MainlandChina`); this crate
//!   never performs silent cross-region fallback.
//! - **Single lock order (`state` -> `store`):** All state-and-store mutations acquire
//!   `SessionInner::state` before calling [`SessionStore`] methods, preventing check-then-act
//!   races and lock-order inversion.
//! - **Staged restore:** [`SessionHandle::restore_from_store`] never transitions to `Active`
//!   or exposes restored credentials until `/setup/ws/1/validate` succeeds and the captured
//!   lifecycle epoch still matches.
//! - **Fail-closed logout & cleanup:** [`SessionHandle::logout`] clears/zeroizes local state,
//!   cancels in-flight work, and enters `CleanupPending` even if persisting the cleanup marker
//!   fails. [`SessionHandle::retry_cleanup`] is scoped to `CleanupPending` and the active
//!   cleanup epoch so stale cleanup calls cannot erase newer sessions.
//! - **Drop-safe single-flight refresh:** Each `/setup/ws/1/validate` flight has a unique
//!   monotonic `flight_id` owned by an RAII [`RefreshFlightGuard`]; aborting/dropping a leader
//!   future cleanly notifies waiters and clears only its own flight slot.
//! - **Account + generation binding:** Account operations require a [`SessionBinding`]
//!   (bound DSID + generation), cancel on logout/account switch, and discard stale responses
//!   before local commit. Note that local cancellation stops waiting, aborts the local
//!   transport stream, and prevents stale local state commits, but cannot un-send bytes
//!   already transmitted onto the network or undo server-side side effects already processed.

use std::cell::Cell;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

thread_local! {
    /// Tracks nested [`PublishPermit`] guards held on the current OS thread so re-entering
    /// any `SessionHandle` transition method while holding a permit fails closed with
    /// `SessionError::Conflict` instead of self-deadlocking on `publish_gate.write()`.
    static ACTIVE_PUBLISH_PERMITS: Cell<usize> = const { Cell::new(0) };
}

use bytes::Bytes;
use icloud_policy::{
    ReadMethod, ReadOperation, RequestScope, ServiceId, ValidatedUrl, service_read_url, validate,
};
use icloud_transport::{
    CancellationToken, Method, Request, RequestBody, SafeHeaderName, SecretValue,
    SessionCredentials,
};
use icloud_types::Region;
use tokio::sync::watch;

use crate::client::{SessionHttpClient, SessionHttpResponse};
use crate::cookies::{COOKIE_WEBAUTH_HSA_TRUST, CookieSet};
use crate::endpoints::{Dsid, ServiceEndpoints, parse_and_validate_setup_response};
use crate::error::{SessionError, SessionStoreError};
use crate::store::{SessionStore, StoredSessionRecord};

const CLIENT_BUILD_NUMBER: &str = "2422Hotfix23";
const CLIENT_MASTERING_NUMBER: &str = "2422Hotfix23";
const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36";

/// Lifecycle state of an owned account session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionStateKind {
    SignedOut,
    Active,
    Expired,
    LoggedOut,
    CleanupPending,
}

/// UI-safe summary of session readiness.
///
/// Deliberately excludes cookies, DSID, tokens, and raw service URLs so it can be safely
/// formatted, inspected, or passed across a UI/JNI boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionSummary {
    pub state: SessionStateKind,
    pub region: Region,
    pub generation: u64,
    pub has_auth_token: bool,
    pub has_hsa_trust: bool,
    pub has_cloudkit_pcs: bool,
    pub has_ck_database_endpoint: bool,
    pub has_drive_endpoint: bool,
    pub has_docs_endpoint: bool,
    pub has_calendar_endpoint: bool,
    pub has_contacts_endpoint: bool,
    pub has_photos_upload_endpoint: bool,
}

/// Bound account + session generation token required for authenticated account operations.
///
/// Redacts DSID in `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub struct SessionBinding {
    dsid: Dsid,
    generation: u64,
}

impl SessionBinding {
    pub fn new(dsid: Dsid, generation: u64) -> Self {
        Self { dsid, generation }
    }

    pub fn dsid(&self) -> &Dsid {
        &self.dsid
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

impl fmt::Debug for SessionBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionBinding")
            .field("dsid", &self.dsid)
            .field("generation", &self.generation)
            .finish()
    }
}

/// Atomic point-in-time snapshot of an active session captured under a single `state` lock.
///
/// Guarantees that `summary`, `binding`, `endpoints`, and `client_id` belong to the exact
/// same session generation and account, preventing split-read races during concurrent
/// `establish`, `restore_from_store`, `refresh`, or `logout`.
#[derive(Clone)]
pub struct ActiveSessionSnapshot {
    pub summary: SessionSummary,
    pub binding: SessionBinding,
    pub endpoints: ServiceEndpoints,
    pub client_id: String,
}

impl fmt::Debug for ActiveSessionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveSessionSnapshot")
            .field("summary", &self.summary)
            .field("binding", &self.binding)
            .field("endpoints", &self.endpoints)
            .field("client_id_len", &self.client_id.len())
            .finish()
    }
}

/// Scoped RAII permit proving that `binding` was active and `cancel` was uncancelled when
/// acquired, while holding the shared `publish_gate` read lock until dropped.
///
/// # Non-Reentrancy & Lock-Order Contract
/// - Global lock order: `publish_gate` -> `state` -> `store`.
/// - Hold ONLY across the final synchronous local publication step (e.g., atomic file rename
///   or bounded in-memory handle registration) — NEVER across `.await`, network I/O, or
///   streaming reads (`!Send` by construction via `RwLockReadGuard`).
/// - Re-entering any [`SessionHandle`] transition method (`establish`, `logout`, `retry_cleanup`,
///   etc.) on the same thread while holding a `PublishPermit` fails closed with
///   [`SessionError::Conflict`] instead of deadlocking.
pub struct PublishPermit<'a> {
    _guard: RwLockReadGuard<'a, ()>,
    binding: SessionBinding,
}

impl PublishPermit<'_> {
    /// Returns the verified active `(dsid, generation)` binding covered by this permit.
    pub fn binding(&self) -> &SessionBinding {
        &self.binding
    }
}

impl Drop for PublishPermit<'_> {
    fn drop(&mut self) {
        ACTIVE_PUBLISH_PERMITS.with(|depth| {
            depth.set(depth.get().saturating_sub(1));
        });
    }
}

impl fmt::Debug for PublishPermit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishPermit")
            .field("binding", &self.binding)
            .finish()
    }
}

/// Opaque handle returned by [`SessionHandle::begin_logout_local`] representing a
/// locally-committed logout (in `CleanupPending` with secrets cleared and operations
/// cancelled) ready for asynchronous remote best-effort logout and cleanup completion via
/// [`SessionHandle::finish_logout`].
///
/// Redacts all sensitive fields in `Debug`.
pub struct PendingLogout {
    cleanup_epoch: u64,
    logout_snapshot: Option<(Region, String, SecretValue)>,
    marker_result: Result<(), SessionStoreError>,
}

impl fmt::Debug for PendingLogout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogout")
            .field("cleanup_epoch", &self.cleanup_epoch)
            .field("has_remote_snapshot", &self.logout_snapshot.is_some())
            .field("marker_persisted", &self.marker_result.is_ok())
            .finish()
    }
}

/// Validated authenticated session seed produced by the web authentication flow.
pub struct SessionSeed {
    pub region: Region,
    pub dsid: Dsid,
    pub endpoints: ServiceEndpoints,
    pub cookies: CookieSet,
    pub client_id: String,
}

impl fmt::Debug for SessionSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSeed")
            .field("region", &self.region)
            .field("dsid", &self.dsid)
            .field("endpoints", &self.endpoints)
            .field("cookies", &self.cookies)
            .finish()
    }
}

struct InFlightRefresh {
    flight_id: u64,
    epoch: u64,
    done_rx: watch::Receiver<Option<Result<SessionSummary, SessionError>>>,
    flight_cancel: CancellationToken,
}

struct SessionState {
    kind: SessionStateKind,
    region: Region,
    generation: u64,
    /// Monotonic invalidation epoch bumped on establish, restore commit, logout, and cleanup.
    epoch: u64,
    /// Monotonic identifier assigned to each single-flight refresh.
    next_flight_id: u64,
    /// Lifecycle-wide cancellation token cancelled on logout or account/session replacement.
    session_cancel: CancellationToken,
    dsid: Option<Dsid>,
    cookies: CookieSet,
    endpoints: ServiceEndpoints,
    client_id: String,
    in_flight: Option<InFlightRefresh>,
}

impl SessionState {
    fn summary(&self) -> SessionSummary {
        SessionSummary {
            state: self.kind,
            region: self.region,
            generation: self.generation,
            has_auth_token: self.cookies.has_auth_token(),
            has_hsa_trust: self.cookies.has_hsa_trust(),
            has_cloudkit_pcs: self.cookies.has_cloudkit_pcs(),
            has_ck_database_endpoint: self.endpoints.ck_database.is_some(),
            has_drive_endpoint: self.endpoints.drive.is_some(),
            has_docs_endpoint: self.endpoints.docs.is_some(),
            has_calendar_endpoint: self.endpoints.calendar.is_some(),
            has_contacts_endpoint: self.endpoints.contacts.is_some(),
            has_photos_upload_endpoint: self.endpoints.photos_upload.is_some(),
        }
    }

    fn clear_secrets(&mut self) {
        self.dsid = None;
        self.cookies.clear();
        self.endpoints = ServiceEndpoints::default();
    }

    fn cancel_active_operations(&mut self) {
        self.session_cancel.cancel();
        self.session_cancel = CancellationToken::new();
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.flight_cancel.cancel();
        }
    }
}

struct SessionInner<C, S> {
    client: Arc<C>,
    store: Arc<S>,
    /// Synchronizes bounded final publication (`try_commit_bound`, shared read lock)
    /// against session lifecycle transitions (`establish`, `logout`, revocation, restore
    /// commit, cleanup; exclusive write lock).
    ///
    /// Global lock order: `publish_gate` -> `state` -> `store`. Never held across `.await`,
    /// network I/O, or streaming reads.
    publish_gate: RwLock<()>,
    state: Mutex<SessionState>,
}

/// Drop-safe RAII guard owning a single-flight refresh slot identified by `flight_id`.
///
/// If the leader future is aborted or dropped before calling [`Self::complete`], `Drop`
/// cancels the underlying transport token, clears `SessionState::in_flight` *only* when
/// `flight_id` still matches (preventing a stale guard from clearing a newer flight), and
/// wakes coalesced waiters with `Err(SessionError::Cancelled)`.
struct RefreshFlightGuard<C, S> {
    inner: Arc<SessionInner<C, S>>,
    flight_id: u64,
    flight_cancel: CancellationToken,
    done_tx: Option<watch::Sender<Option<Result<SessionSummary, SessionError>>>>,
}

impl<C, S> RefreshFlightGuard<C, S> {
    fn complete(mut self, result: Result<SessionSummary, SessionError>) {
        if let Ok(mut guard) = self.inner.state.lock()
            && guard
                .in_flight
                .as_ref()
                .is_some_and(|f| f.flight_id == self.flight_id)
        {
            guard.in_flight = None;
        }
        if let Some(tx) = self.done_tx.take() {
            let _ = tx.send(Some(result));
        }
    }
}

impl<C, S> Drop for RefreshFlightGuard<C, S> {
    fn drop(&mut self) {
        if let Some(tx) = self.done_tx.take() {
            self.flight_cancel.cancel();
            if let Ok(mut guard) = self.inner.state.lock()
                && guard
                    .in_flight
                    .as_ref()
                    .is_some_and(|f| f.flight_id == self.flight_id)
            {
                guard.in_flight = None;
            }
            let _ = tx.send(Some(Err(SessionError::Cancelled)));
        }
    }
}

/// Owned, concurrency-safe handle to a single Apple account session bound to one [`Region`].
pub struct SessionHandle<C, S> {
    inner: Arc<SessionInner<C, S>>,
}

impl<C, S> Clone for SessionHandle<C, S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C, S> fmt::Debug for SessionHandle<C, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary = self.summary_snapshot();
        f.debug_struct("SessionHandle")
            .field("summary", &summary)
            .finish()
    }
}

impl<C, S> SessionHandle<C, S> {
    fn summary_snapshot(&self) -> SessionSummary {
        match self.inner.state.lock() {
            Ok(guard) => guard.summary(),
            Err(_) => SessionSummary {
                state: SessionStateKind::Expired,
                region: Region::Global,
                generation: 0,
                has_auth_token: false,
                has_hsa_trust: false,
                has_cloudkit_pcs: false,
                has_ck_database_endpoint: false,
                has_drive_endpoint: false,
                has_docs_endpoint: false,
                has_calendar_endpoint: false,
                has_contacts_endpoint: false,
                has_photos_upload_endpoint: false,
            },
        }
    }
}

impl<C: SessionHttpClient, S: SessionStore> SessionHandle<C, S> {
    /// Creates a new owned session handle bound to an explicit [`Region`].
    ///
    /// If the backing store reports a pending logout cleanup marker, the handle starts in
    /// [`SessionStateKind::CleanupPending`] and blocks restoration, requests, or new sign-in
    /// until [`Self::retry_cleanup`] succeeds.
    pub fn new(region: Region, client: Arc<C>, store: Arc<S>) -> Result<Self, SessionError> {
        let cleanup_pending = store.is_cleanup_pending()?;
        let kind = if cleanup_pending {
            SessionStateKind::CleanupPending
        } else {
            SessionStateKind::SignedOut
        };
        let client_id = generate_client_id()?;
        Ok(Self {
            inner: Arc::new(SessionInner {
                client,
                store,
                publish_gate: RwLock::new(()),
                state: Mutex::new(SessionState {
                    kind,
                    region,
                    generation: 0,
                    epoch: 0,
                    next_flight_id: 0,
                    session_cancel: CancellationToken::new(),
                    dsid: None,
                    cookies: CookieSet::new(),
                    endpoints: ServiceEndpoints::default(),
                    client_id,
                    in_flight: None,
                }),
            }),
        })
    }

    /// Returns a UI-safe summary without holding any recursive lock.
    pub fn summary(&self) -> SessionSummary {
        self.summary_snapshot()
    }

    /// Returns the active `(dsid, generation)` binding required for account operations.
    pub fn active_binding(&self) -> Option<SessionBinding> {
        let guard = self.inner.state.lock().ok()?;
        if guard.kind == SessionStateKind::Active {
            guard
                .dsid
                .clone()
                .map(|dsid| SessionBinding::new(dsid, guard.generation))
        } else {
            None
        }
    }

    /// Returns a copy of the bound account DSID when active (redacted in `Debug`).
    pub fn account_dsid(&self) -> Option<Dsid> {
        self.active_binding().map(|b| b.dsid)
    }

    /// Returns a snapshot of the validated regional service endpoints when active.
    pub fn endpoints(&self) -> Option<ServiceEndpoints> {
        let guard = self.inner.state.lock().ok()?;
        if guard.kind == SessionStateKind::Active {
            Some(guard.endpoints.clone())
        } else {
            None
        }
    }

    /// Returns an atomic snapshot (`summary`, `binding`, `endpoints`, `client_id`) captured
    /// under a single `state` lock, failing closed with the exact lifecycle error if inactive.
    pub fn active_snapshot(&self) -> Result<ActiveSessionSnapshot, SessionError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;
        match guard.kind {
            SessionStateKind::CleanupPending => return Err(SessionError::CleanupPending),
            SessionStateKind::Expired => return Err(SessionError::SessionExpired),
            SessionStateKind::SignedOut | SessionStateKind::LoggedOut => {
                return Err(SessionError::NotAuthenticated);
            }
            SessionStateKind::Active => {}
        }
        let Some(dsid) = guard.dsid.clone() else {
            return Err(SessionError::NotAuthenticated);
        };
        Ok(ActiveSessionSnapshot {
            summary: guard.summary(),
            binding: SessionBinding::new(dsid, guard.generation),
            endpoints: guard.endpoints.clone(),
            client_id: guard.client_id.clone(),
        })
    }

    /// Acquires the exclusive transition write lock on `publish_gate`, failing closed with
    /// [`SessionError::Conflict`] if the current thread already holds a [`PublishPermit`].
    fn acquire_transition_write_lock(&self) -> Result<RwLockWriteGuard<'_, ()>, SessionError> {
        if ACTIVE_PUBLISH_PERMITS.with(|depth| depth.get() > 0) {
            return Err(SessionError::Conflict);
        }
        self.inner
            .publish_gate
            .write()
            .map_err(|_| SessionError::Conflict)
    }

    /// Establishes an active session from a validated [`SessionSeed`] (produced by
    /// `icloud-auth` after `/setup/ws/1/accountLogin`).
    ///
    /// Acquires `state` lock before calling [`SessionStore`] (single lock order), persists
    /// atomically *before* committing in-memory active state, cancels any prior session
    /// operations, and bumps both `epoch` and `generation`.
    pub fn establish(&self, seed: SessionSeed) -> Result<SessionSummary, SessionError> {
        if !seed.cookies.has_auth_token() {
            return Err(SessionError::MissingRequiredCookies);
        }
        if !is_valid_client_id(&seed.client_id) {
            return Err(SessionError::InvalidValidationResponse);
        }

        let _publish_guard = self.acquire_transition_write_lock()?;
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;

        if guard.kind == SessionStateKind::CleanupPending
            || self.inner.store.is_cleanup_pending()?
        {
            guard.kind = SessionStateKind::CleanupPending;
            return Err(SessionError::CleanupPending);
        }
        if seed.region != guard.region {
            return Err(SessionError::RegionMismatch);
        }

        let Some(cookie_header) = seed.cookies.to_cookie_header()? else {
            return Err(SessionError::MissingRequiredCookies);
        };

        let next_generation = guard.generation.saturating_add(1);
        let record = StoredSessionRecord {
            region: seed.region,
            dsid: seed.dsid.clone(),
            generation: next_generation,
            cookie_header,
            client_id: seed.client_id.clone(),
        };

        // Persist atomically before mutating active session state.
        // `WriteFailed` (known-no-commit) preserves prior state; `CommitUncertain` immediately
        // invalidates epoch/binding, clears secrets, cancels operations, and enters CleanupPending.
        self.save_atomic_or_fail_closed_locked(&mut guard, &record)?;

        // Cancel any stale in-flight refresh or account operations from a prior session.
        guard.cancel_active_operations();
        guard.epoch = guard.epoch.saturating_add(1);
        guard.generation = next_generation;
        guard.kind = SessionStateKind::Active;
        guard.dsid = Some(seed.dsid);
        guard.cookies = seed.cookies;
        guard.endpoints = seed.endpoints;
        guard.client_id = seed.client_id;

        Ok(guard.summary())
    }

    /// Restores a previously stored session record using staged validation.
    ///
    /// - Never transitions to `Active` or exposes restored credentials until
    ///   `/setup/ws/1/validate` succeeds, endpoints/DSID validate, and the captured lifecycle
    ///   epoch still matches.
    /// - If `logout()` or `establish()` runs concurrently during a delayed store load or
    ///   in-flight `/validate`, the staged restore is discarded with `SessionInvalidated`
    ///   without exposing old credentials or harming the new state.
    pub async fn restore_from_store(
        &self,
        cancel: CancellationToken,
    ) -> Result<SessionSummary, SessionError> {
        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }

        let (restore_epoch, region, lifecycle_cancel) = {
            let mut guard = self
                .inner
                .state
                .lock()
                .map_err(|_| SessionError::Conflict)?;
            if guard.kind == SessionStateKind::CleanupPending
                || self.inner.store.is_cleanup_pending()?
            {
                guard.kind = SessionStateKind::CleanupPending;
                return Err(SessionError::CleanupPending);
            }
            if guard.kind == SessionStateKind::Active {
                return Err(SessionError::Conflict);
            }
            (guard.epoch, guard.region, guard.session_cancel.clone())
        };

        // Load outside the state lock so a slow store does not block logout/establish;
        // epoch checks below discard any stale result.
        let Some(record) = self.inner.store.load()? else {
            return Err(SessionError::NotAuthenticated);
        };

        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }
        if record.region != region {
            return Err(SessionError::RegionMismatch);
        }
        if !is_valid_client_id(&record.client_id) {
            return Err(SessionError::InvalidValidationResponse);
        }

        let mut staged_cookies =
            CookieSet::parse_cookie_header(record.cookie_header.expose_secret())?;
        if !staged_cookies.has_auth_token() {
            return Err(SessionError::MissingRequiredCookies);
        }
        let Some(cookie_header) = staged_cookies.to_cookie_header()? else {
            return Err(SessionError::MissingRequiredCookies);
        };

        // Fail fast if logout or establish raced with store.load().
        {
            let guard = self
                .inner
                .state
                .lock()
                .map_err(|_| SessionError::Conflict)?;
            if guard.kind == SessionStateKind::CleanupPending {
                return Err(SessionError::CleanupPending);
            }
            if guard.epoch != restore_epoch || guard.kind == SessionStateKind::Active {
                return Err(SessionError::SessionInvalidated);
            }
        }

        let validate_url = build_validate_url(region, &record.client_id)?;
        let req_cancel = CancellationToken::new();
        let request = Request::post(validate_url.clone())
            .header(SafeHeaderName::UserAgent, DEFAULT_USER_AGENT)?
            .header(SafeHeaderName::Accept, "*/*")?
            .credentials(
                SessionCredentials::new()
                    .with_cookie(cookie_header)
                    .with_region_origin(true),
            )
            .body(RequestBody::json(Bytes::from_static(b"{}")))
            .cancellation(req_cancel.clone())
            .build()?;

        let response = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                req_cancel.cancel();
                return Err(SessionError::Cancelled);
            }
            () = lifecycle_cancel.cancelled() => {
                req_cancel.cancel();
                return Err(SessionError::SessionInvalidated);
            }
            res = self.inner.client.send(request) => res?,
        };

        if response.final_scope != RequestScope::Session(region) {
            return Err(SessionError::RegionMismatch);
        }

        match response.status {
            200 => {}
            401 | 421 => {
                return self.invalidate_stale_restore_if_current(restore_epoch, &cancel);
            }
            409 => return Err(SessionError::Conflict),
            429 => return Err(SessionError::RateLimited),
            status => return Err(SessionError::HttpStatus(status)),
        }

        let payload = parse_and_validate_setup_response(&response.body, region)?;
        if payload.dsid != record.dsid {
            return Err(SessionError::AccountMismatch);
        }

        let mut cookies_changed =
            staged_cookies.apply_set_cookies_for_origin(&response.set_cookies, &validate_url)?;
        if let Some(first_trust) = payload.trust_tokens.first()
            && staged_cookies.set(COOKIE_WEBAUTH_HSA_TRUST, first_trust.expose_secret())?
        {
            cookies_changed = true;
        }
        if !staged_cookies.has_auth_token() {
            return self.invalidate_stale_restore_if_current(restore_epoch, &cancel);
        }

        // Single lock order (publish_gate -> state -> store) with strict cancellation and epoch checks before commit.
        let _publish_guard = self.acquire_transition_write_lock()?;
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;

        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }
        if guard.kind == SessionStateKind::CleanupPending
            || self.inner.store.is_cleanup_pending()?
        {
            guard.kind = SessionStateKind::CleanupPending;
            return Err(SessionError::CleanupPending);
        }
        if guard.epoch != restore_epoch || guard.kind == SessionStateKind::Active {
            return Err(SessionError::SessionInvalidated);
        }

        let next_generation = record.generation.max(guard.generation.saturating_add(1));
        if cookies_changed {
            let Some(serialized) = staged_cookies.to_cookie_header()? else {
                return Err(SessionError::MissingRequiredCookies);
            };
            let updated = StoredSessionRecord {
                region,
                dsid: record.dsid.clone(),
                generation: next_generation,
                cookie_header: serialized,
                client_id: record.client_id.clone(),
            };
            self.save_atomic_or_fail_closed_locked(&mut guard, &updated)?;
        }

        guard.epoch = guard.epoch.saturating_add(1);
        guard.generation = next_generation;
        guard.kind = SessionStateKind::Active;
        guard.dsid = Some(record.dsid);
        guard.cookies = staged_cookies;
        guard.endpoints = payload.endpoints;
        guard.client_id = record.client_id;

        Ok(guard.summary())
    }

    /// Performs a drop-safe single-flight `/setup/ws/1/validate` refresh for the active session.
    ///
    /// - Concurrent callers coalesce onto one in-flight request (no retry storms).
    /// - Aborting or dropping the leader future cleans up the flight slot via RAII
    ///   [`RefreshFlightGuard`] and wakes coalesced waiters so subsequent retries succeed.
    /// - Never performs silent cross-region fallback; checks `epoch` before committing.
    /// - Routine cookie rotation does not bump `generation`.
    pub async fn refresh(&self, cancel: CancellationToken) -> Result<SessionSummary, SessionError> {
        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }

        enum RefreshAction<C, S> {
            Wait(watch::Receiver<Option<Result<SessionSummary, SessionError>>>),
            Lead {
                captured_epoch: u64,
                region: Region,
                bound_dsid: Dsid,
                client_id: String,
                cookie_header: SecretValue,
                flight_cancel: CancellationToken,
                flight_guard: RefreshFlightGuard<C, S>,
            },
        }

        let action = {
            let mut guard = self
                .inner
                .state
                .lock()
                .map_err(|_| SessionError::Conflict)?;

            match guard.kind {
                SessionStateKind::CleanupPending => return Err(SessionError::CleanupPending),
                SessionStateKind::Expired => return Err(SessionError::SessionExpired),
                SessionStateKind::SignedOut | SessionStateKind::LoggedOut => {
                    return Err(SessionError::NotAuthenticated);
                }
                SessionStateKind::Active => {}
            }

            if let Some(existing) = guard.in_flight.as_ref()
                && existing.epoch == guard.epoch
            {
                RefreshAction::Wait(existing.done_rx.clone())
            } else {
                let Some(cookie_header) = guard.cookies.to_cookie_header()? else {
                    return Err(SessionError::MissingRequiredCookies);
                };
                let Some(bound_dsid) = guard.dsid.clone() else {
                    return Err(SessionError::NotAuthenticated);
                };

                guard.next_flight_id = guard.next_flight_id.saturating_add(1);
                let flight_id = guard.next_flight_id;
                let flight_cancel = CancellationToken::new();
                let (done_tx, done_rx) = watch::channel(None);
                let epoch = guard.epoch;
                guard.in_flight = Some(InFlightRefresh {
                    flight_id,
                    epoch,
                    done_rx,
                    flight_cancel: flight_cancel.clone(),
                });

                let flight_guard = RefreshFlightGuard {
                    inner: Arc::clone(&self.inner),
                    flight_id,
                    flight_cancel: flight_cancel.clone(),
                    done_tx: Some(done_tx),
                };

                RefreshAction::Lead {
                    captured_epoch: epoch,
                    region: guard.region,
                    bound_dsid,
                    client_id: guard.client_id.clone(),
                    cookie_header,
                    flight_cancel,
                    flight_guard,
                }
            }
        };

        let (
            captured_epoch,
            region,
            bound_dsid,
            client_id,
            cookie_header,
            flight_cancel,
            flight_guard,
        ) = match action {
            RefreshAction::Wait(mut rx) => {
                return await_coalesced_refresh(&mut rx, cancel).await;
            }
            RefreshAction::Lead {
                captured_epoch,
                region,
                bound_dsid,
                client_id,
                cookie_header,
                flight_cancel,
                flight_guard,
            } => (
                captured_epoch,
                region,
                bound_dsid,
                client_id,
                cookie_header,
                flight_cancel,
                flight_guard,
            ),
        };

        let result = self
            .execute_validate_flight(
                captured_epoch,
                region,
                bound_dsid,
                client_id,
                cookie_header,
                flight_cancel,
                cancel,
            )
            .await;

        flight_guard.complete(result);
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_validate_flight(
        &self,
        captured_epoch: u64,
        region: Region,
        bound_dsid: Dsid,
        client_id: String,
        cookie_header: SecretValue,
        flight_cancel: CancellationToken,
        leader_cancel: CancellationToken,
    ) -> Result<SessionSummary, SessionError> {
        let validate_url = build_validate_url(region, &client_id)?;
        let creds = SessionCredentials::new()
            .with_cookie(cookie_header)
            .with_region_origin(true);

        let request = Request::post(validate_url.clone())
            .header(SafeHeaderName::UserAgent, DEFAULT_USER_AGENT)?
            .header(SafeHeaderName::Accept, "*/*")?
            .credentials(creds)
            .body(RequestBody::json(Bytes::from_static(b"{}")))
            .cancellation(flight_cancel.clone())
            .build()?;

        let response = tokio::select! {
            biased;
            () = leader_cancel.cancelled() => {
                flight_cancel.cancel();
                return Err(SessionError::Cancelled);
            }
            res = self.inner.client.send(request) => {
                res?
            }
        };

        if response.final_scope != RequestScope::Session(region) {
            return Err(SessionError::RegionMismatch);
        }

        // Classify HTTP status before touching state. 429 and 5xx are NOT revocation.
        match response.status {
            200 => {}
            401 | 421 => {
                let _publish_guard = self.acquire_transition_write_lock()?;
                let mut guard = self
                    .inner
                    .state
                    .lock()
                    .map_err(|_| SessionError::Conflict)?;
                if leader_cancel.is_cancelled() {
                    return Err(SessionError::Cancelled);
                }
                if guard.epoch != captured_epoch
                    || guard.kind != SessionStateKind::Active
                    || guard.dsid.as_ref() != Some(&bound_dsid)
                {
                    return Err(SessionError::SessionInvalidated);
                }
                return Err(self.invalidate_expired_session_locked(&mut guard));
            }
            409 => return Err(SessionError::Conflict),
            429 => return Err(SessionError::RateLimited),
            status => return Err(SessionError::HttpStatus(status)),
        }

        let payload = parse_and_validate_setup_response(&response.body, region)?;
        if payload.dsid != bound_dsid {
            return Err(SessionError::AccountMismatch);
        }

        let _publish_guard = self.acquire_transition_write_lock()?;
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;

        if leader_cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }

        // Anti-resurrection guard: discard result if logout or account switch occurred.
        if guard.epoch != captured_epoch
            || guard.kind != SessionStateKind::Active
            || guard.dsid.as_ref() != Some(&bound_dsid)
        {
            return Err(SessionError::SessionInvalidated);
        }

        // Apply rotated cookies onto a staged copy first so malformed Set-Cookie headers
        // never corrupt active session state.
        let mut next_cookies = guard.cookies.clone();
        let mut cookies_changed =
            next_cookies.apply_set_cookies_for_origin(&response.set_cookies, &validate_url)?;
        if let Some(first_trust) = payload.trust_tokens.first()
            && next_cookies.set(COOKIE_WEBAUTH_HSA_TRUST, first_trust.expose_secret())?
        {
            cookies_changed = true;
        }
        if !next_cookies.has_auth_token() {
            return Err(self.invalidate_expired_session_locked(&mut guard));
        }

        if cookies_changed {
            let Some(serialized) = next_cookies.to_cookie_header()? else {
                return Err(SessionError::MissingRequiredCookies);
            };
            let record = StoredSessionRecord {
                region: guard.region,
                dsid: bound_dsid,
                generation: guard.generation,
                cookie_header: serialized,
                client_id: guard.client_id.clone(),
            };
            self.save_atomic_or_fail_closed_locked(&mut guard, &record)?;
            guard.cookies = next_cookies;
        }

        guard.endpoints = payload.endpoints;
        Ok(guard.summary())
    }

    /// Executes an authenticated account request bound to [`SessionBinding`] (mandatory
    /// expected DSID + generation).
    ///
    /// This is the sole public integration boundary for authenticated regional service calls
    /// (raw authenticated `Request` construction is intentionally not exported):
    /// - Binds cancellation to both caller `cancel` and the session lifecycle token (cancelled
    ///   immediately on `logout()`, revocation, or `establish()`).
    /// - Requires `final_scope == RequestScope::Session(region)` before returning any response
    ///   (rejecting `CookieFree` redirect bodies fail-closed with `RegionMismatch`).
    /// - Re-verifies `(Active, epoch, dsid, generation)` and caller cancellation under the
    ///   `state` lock before committing cookie rotations or returning the response.
    /// - Confirmed `401`/`421` expiration or valid root-scoped auth-token deletion on `200`
    ///   atomically invalidates the current binding/epoch, cancels operations, zeroizes local
    ///   secrets, and durably clears the stored record (or enters `CleanupPending` on store
    ///   failure). `429` and `5xx` responses are never treated as revocation.
    /// - **Already-sent request limit:** Cancelling an in-flight request aborts the local
    ///   stream and prevents stale local commits, but cannot un-send bytes already transmitted
    ///   onto the network or undo server-side side effects already processed by Apple.
    pub async fn execute_account_request(
        &self,
        binding: &SessionBinding,
        method: Method,
        raw_url: &str,
        body: RequestBody,
        cancel: CancellationToken,
    ) -> Result<SessionHttpResponse, SessionError> {
        self.execute_account_request_inner(binding, method, raw_url, None, body, None, cancel)
            .await
    }

    /// Executes an authenticated account request with an explicit `max_response_bytes` limit
    /// enforced on [`icloud_transport::Request`] **before** the response body is buffered.
    pub async fn execute_account_request_bounded(
        &self,
        binding: &SessionBinding,
        method: Method,
        raw_url: &str,
        body: RequestBody,
        max_response_bytes: u64,
        cancel: CancellationToken,
    ) -> Result<SessionHttpResponse, SessionError> {
        self.execute_account_request_inner(
            binding,
            method,
            raw_url,
            None,
            body,
            Some(max_response_bytes),
            cancel,
        )
        .await
    }

    /// Metadata-only service read using the currently authenticated discovery capability.
    /// The endpoint and method are selected from the immutable operation scope, not its caller.
    // Separate parameters preserve typed scope, bounded payload and cancellation at call sites.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_service_read(
        &self,
        binding: &SessionBinding,
        service: ServiceId,
        operation: ReadOperation,
        query: &[(&str, &str)],
        body: RequestBody,
        max_response_bytes: u64,
        cancel: CancellationToken,
    ) -> Result<SessionHttpResponse, SessionError> {
        let snapshot = self.active_snapshot()?;
        if &snapshot.binding != binding {
            return Err(SessionError::SessionInvalidated);
        }
        let endpoint = match service {
            ServiceId::Photos | ServiceId::Notes | ServiceId::Reminders => {
                snapshot.endpoints.ck_database
            }
            ServiceId::Drive => snapshot.endpoints.drive,
            ServiceId::Calendar => snapshot.endpoints.calendar,
            ServiceId::Contacts => snapshot.endpoints.contacts,
        }
        .ok_or(SessionError::InvalidValidationResponse)?;
        let mut scoped_query = Vec::with_capacity(query.len() + 2);
        for &(name, value) in query {
            if (name == "dsid" && value != snapshot.binding.dsid().as_str())
                || (name == "clientId" && value != snapshot.client_id)
            {
                return Err(SessionError::AccountMismatch);
            }
            scoped_query.push((name, value));
        }
        if service != ServiceId::Drive && !scoped_query.iter().any(|(k, _)| *k == "dsid") {
            scoped_query.push(("dsid", snapshot.binding.dsid().as_str()));
        }
        let url = service_read_url(
            service,
            operation,
            snapshot.summary.region,
            &endpoint,
            &scoped_query,
        )?;
        let method = match operation.method() {
            ReadMethod::Get => Method::Get,
            ReadMethod::Post => Method::Post,
        };
        self.execute_account_request_inner(
            binding,
            method,
            "",
            Some(url),
            body,
            Some(max_response_bytes),
            cancel,
        )
        .await
    }

    // One shared authenticated path for legacy and marked service URLs.
    #[allow(clippy::too_many_arguments)]
    async fn execute_account_request_inner(
        &self,
        binding: &SessionBinding,
        method: Method,
        raw_url: &str,
        scoped_url: Option<ValidatedUrl>,
        body: RequestBody,
        max_response_bytes: Option<u64>,
        cancel: CancellationToken,
    ) -> Result<SessionHttpResponse, SessionError> {
        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }

        let (captured_epoch, region, cookie_header, lifecycle_cancel) = {
            let guard = self
                .inner
                .state
                .lock()
                .map_err(|_| SessionError::Conflict)?;
            verify_active_binding(&guard, binding)?;
            let Some(cookie_header) = guard.cookies.to_cookie_header()? else {
                return Err(SessionError::MissingRequiredCookies);
            };
            (
                guard.epoch,
                guard.region,
                cookie_header,
                guard.session_cancel.clone(),
            )
        };

        let validated_url = match scoped_url {
            Some(url)
                if url.scope() == RequestScope::Session(region)
                    && url.read_operation().is_some() =>
            {
                url
            }
            Some(_) => return Err(SessionError::RegionMismatch),
            None => validate(raw_url, RequestScope::Session(region))?,
        };
        let req_cancel = CancellationToken::new();
        let mut builder = Request::builder(method, validated_url.clone())
            .header(SafeHeaderName::UserAgent, DEFAULT_USER_AGENT)?
            .header(SafeHeaderName::Accept, "*/*")?
            .credentials(
                SessionCredentials::new()
                    .with_cookie(cookie_header)
                    .with_region_origin(true),
            )
            .body(body)
            .cancellation(req_cancel.clone());
        if let Some(limit) = max_response_bytes {
            builder = builder.max_response_bytes(limit)?;
        }
        let request = builder.build()?;

        let response = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                req_cancel.cancel();
                return Err(SessionError::Cancelled);
            }
            () = lifecycle_cancel.cancelled() => {
                req_cancel.cancel();
                return Err(SessionError::SessionInvalidated);
            }
            res = self.inner.client.send(request) => res?,
        };

        // Require Session(region) final scope before returning or acting on any account response;
        // reject CookieFree redirect bodies fail-closed.
        if response.final_scope != RequestScope::Session(region) {
            return Err(SessionError::RegionMismatch);
        }

        let _publish_guard = self.acquire_transition_write_lock()?;
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;

        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }
        if guard.epoch != captured_epoch || verify_active_binding(&guard, binding).is_err() {
            return Err(SessionError::SessionInvalidated);
        }

        // Confirmed 401/421 expiration atomically revokes the current binding; 429/5xx do not.
        if matches!(response.status, 401 | 421) {
            return Err(self.invalidate_expired_session_locked(&mut guard));
        }

        if response.status == 200 && !response.set_cookies.is_empty() {
            let mut next_cookies = guard.cookies.clone();
            let changed =
                next_cookies.apply_set_cookies_for_origin(&response.set_cookies, &validated_url)?;
            if !next_cookies.has_auth_token() {
                return Err(self.invalidate_expired_session_locked(&mut guard));
            }
            if changed {
                let Some(serialized) = next_cookies.to_cookie_header()? else {
                    return Err(SessionError::MissingRequiredCookies);
                };
                let record = StoredSessionRecord {
                    region: guard.region,
                    dsid: binding.dsid.clone(),
                    generation: guard.generation,
                    cookie_header: serialized,
                    client_id: guard.client_id.clone(),
                };
                self.save_atomic_or_fail_closed_locked(&mut guard, &record)?;
                guard.cookies = next_cookies;
            }
        }

        Ok(response)
    }

    /// Acquires a scoped, `!Send` [`PublishPermit`] proving `binding` is active and `cancel`
    /// is uncancelled while holding `publish_gate.read()` against concurrent session
    /// transitions (`logout`, `401`/`421` revocation, `establish`/switch, restore commit, and
    /// cleanup).
    ///
    /// Replaces arbitrary callback execution under the gate: callers hold the returned permit
    /// strictly across the final synchronous local publication step (e.g., atomic rename or
    /// bounded handle-table update), never across `.await`, network I/O, or streaming reads.
    /// Re-entering any [`SessionHandle`] transition method on the same thread while holding
    /// the permit fails closed with [`SessionError::Conflict`].
    pub fn acquire_publish_permit(
        &self,
        binding: &SessionBinding,
        cancel: &CancellationToken,
    ) -> Result<PublishPermit<'_>, SessionError> {
        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }

        let publish_guard = self
            .inner
            .publish_gate
            .read()
            .map_err(|_| SessionError::Conflict)?;

        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }

        {
            let guard = self
                .inner
                .state
                .lock()
                .map_err(|_| SessionError::Conflict)?;
            verify_active_binding(&guard, binding)?;
        }

        ACTIVE_PUBLISH_PERMITS.with(|depth| {
            depth.set(depth.get().saturating_add(1));
        });

        Ok(PublishPermit {
            _guard: publish_guard,
            binding: binding.clone(),
        })
    }

    /// Persists `record` while holding `publish_gate.write()` + `state.lock()`.
    ///
    /// - `SessionStoreError::WriteFailed` (known-no-commit): previous durable state is proven
    ///   unchanged; leaves in-memory state untouched.
    /// - `SessionStoreError::CommitUncertain`: durable state cannot be proven; immediately
    ///   cancels active operations, bumps `epoch`, clears in-memory secrets/endpoints, enters
    ///   `CleanupPending`, best-effort marks store cleanup pending, and returns the structured
    ///   persistence error.
    fn save_atomic_or_fail_closed_locked(
        &self,
        guard: &mut SessionState,
        record: &StoredSessionRecord,
    ) -> Result<(), SessionError> {
        match self.inner.store.save_atomic(record) {
            Ok(()) => Ok(()),
            Err(SessionStoreError::CommitUncertain) => {
                guard.cancel_active_operations();
                guard.epoch = guard.epoch.saturating_add(1);
                guard.clear_secrets();
                guard.kind = SessionStateKind::CleanupPending;
                let _ = self.inner.store.mark_cleanup_pending();
                Err(SessionError::Storage(SessionStoreError::CommitUncertain))
            }
            Err(err) => Err(SessionError::Storage(err)),
        }
    }

    fn invalidate_stale_restore_if_current(
        &self,
        restore_epoch: u64,
        cancel: &CancellationToken,
    ) -> Result<SessionSummary, SessionError> {
        let _publish_guard = self.acquire_transition_write_lock()?;
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;
        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }
        if guard.kind == SessionStateKind::CleanupPending {
            return Err(SessionError::CleanupPending);
        }
        if guard.epoch != restore_epoch || guard.kind == SessionStateKind::Active {
            return Err(SessionError::SessionInvalidated);
        }
        Err(self.invalidate_expired_session_locked(&mut guard))
    }

    /// Atomically revokes the current session under the `state` lock (`state` -> `store`):
    /// cancels active operations, bumps `epoch`, zeroizes local secrets, and durably clears
    /// the stored record. If durable store clearing fails, transitions to `CleanupPending`
    /// (fail-closed) and returns `SessionError::Storage`; otherwise transitions to `Expired`
    /// and returns `SessionError::SessionExpired`.
    fn invalidate_expired_session_locked(&self, guard: &mut SessionState) -> SessionError {
        guard.cancel_active_operations();
        guard.epoch = guard.epoch.saturating_add(1);
        guard.clear_secrets();

        if let Err(err) = self.inner.store.mark_cleanup_pending() {
            guard.kind = SessionStateKind::CleanupPending;
            return SessionError::Storage(err);
        }
        if let Err(err) = self.inner.store.complete_cleanup() {
            guard.kind = SessionStateKind::CleanupPending;
            return SessionError::Storage(err);
        }

        guard.kind = SessionStateKind::Expired;
        SessionError::SessionExpired
    }

    /// Builds an explicit `CookieFree` transfer request that NEVER attaches session cookies
    /// or account headers, even while a session is active.
    pub fn build_cookie_free_request(
        &self,
        method: Method,
        raw_url: &str,
        cancel: CancellationToken,
    ) -> Result<Request, SessionError> {
        let validated_url = validate(raw_url, RequestScope::CookieFree)?;
        Ok(Request::builder(method, validated_url)
            .header(SafeHeaderName::UserAgent, DEFAULT_USER_AGENT)?
            .header(SafeHeaderName::Accept, "*/*")?
            .cancellation(cancel)
            .build()?)
    }

    /// Executes Phase 1 of logout synchronously under `publish_gate.write()` + `state.lock()`:
    /// immediately cancels all in-flight refresh/account operations, bumps `epoch`,
    /// clears/zeroizes local secrets, transitions to `CleanupPending`, and persists the durable
    /// cleanup marker.
    ///
    /// Callers that synchronize outer facade locks with session transitions can invoke
    /// `begin_logout_local` while holding their synchronous transition lock, drop that lock,
    /// and then `.await` [`Self::finish_logout`] without any `std::sync::Mutex` held across
    /// `.await` and with zero race window against concurrent `establish()`.
    pub fn begin_logout_local(&self) -> Result<PendingLogout, SessionError> {
        let _publish_guard = self.acquire_transition_write_lock()?;
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;

        let logout_snapshot = if guard.cookies.has_auth_token() {
            guard
                .cookies
                .to_cookie_header()
                .ok()
                .flatten()
                .map(|cookie| (guard.region, guard.client_id.clone(), cookie))
        } else {
            None
        };

        guard.cancel_active_operations();
        guard.epoch = guard.epoch.saturating_add(1);
        let cleanup_epoch = guard.epoch;
        guard.clear_secrets();
        guard.kind = SessionStateKind::CleanupPending;

        let marker_result = self.inner.store.mark_cleanup_pending();
        Ok(PendingLogout {
            cleanup_epoch,
            logout_snapshot,
            marker_result,
        })
    }

    /// Executes Phase 2 of logout asynchronously: performs the best-effort
    /// `POST /setup/ws/1/logout?trustBrowsers=false&allBrowsers=false` using the snapshotted
    /// cookies and completes cleanup scoped strictly to `pending.cleanup_epoch`.
    pub async fn finish_logout(
        &self,
        pending: PendingLogout,
        cancel: CancellationToken,
    ) -> Result<(), SessionError> {
        let PendingLogout {
            cleanup_epoch,
            logout_snapshot,
            marker_result,
        } = pending;

        if let Some((region, client_id, cookie_header)) = logout_snapshot
            && !cancel.is_cancelled()
        {
            let logout_url_str = format!(
                "{}/setup/ws/1/logout?trustBrowsers=false&allBrowsers=false&clientBuildNumber={CLIENT_BUILD_NUMBER}&clientMasteringNumber={CLIENT_MASTERING_NUMBER}&clientId={client_id}",
                region.setup_url()
            );
            if let Ok(validated_url) = validate(&logout_url_str, RequestScope::Session(region))
                && let Ok(req) = Request::post(validated_url)
                    .header(SafeHeaderName::UserAgent, DEFAULT_USER_AGENT)
                    .and_then(|b| b.header(SafeHeaderName::Accept, "*/*"))
                    .and_then(|b| {
                        b.credentials(
                            SessionCredentials::new()
                                .with_cookie(cookie_header)
                                .with_region_origin(true),
                        )
                        .body(RequestBody::json(Bytes::from_static(
                            br#"{"trustBrowsers":false,"allBrowsers":false}"#,
                        )))
                        .cancellation(cancel)
                        .build()
                    })
            {
                let _ = self.inner.client.send(req).await;
            }
        }

        if let Err(err) = marker_result {
            return Err(SessionError::Storage(err));
        }

        self.retry_cleanup_at_epoch(Some(cleanup_epoch))
    }

    /// Signs out of the session by running [`Self::begin_logout_local`] followed by
    /// [`Self::finish_logout`].
    pub async fn logout(&self, cancel: CancellationToken) -> Result<(), SessionError> {
        let pending = self.begin_logout_local()?;
        self.finish_logout(pending, cancel).await
    }

    /// Retries completing a pending logout cleanup marker when in `CleanupPending`.
    ///
    /// Scoped under the `state` lock (`state` -> `store`): if the session is no longer in
    /// `CleanupPending` (e.g., already cleaned up or a newer session is active), this is a
    /// fail-closed no-op/rejection that never touches the backing store.
    pub fn retry_cleanup(&self) -> Result<(), SessionError> {
        self.retry_cleanup_at_epoch(None)
    }

    fn retry_cleanup_at_epoch(&self, expected_epoch: Option<u64>) -> Result<(), SessionError> {
        let _publish_guard = self.acquire_transition_write_lock()?;
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;

        if guard.kind != SessionStateKind::CleanupPending {
            return if expected_epoch.is_some() {
                Err(SessionError::SessionInvalidated)
            } else {
                Ok(())
            };
        }
        if expected_epoch.is_some_and(|e| e != guard.epoch) {
            return Err(SessionError::SessionInvalidated);
        }

        // Ensure store marker is cleared and any previously unpersisted logout is wiped.
        if !self.inner.store.is_cleanup_pending()? {
            self.inner.store.mark_cleanup_pending()?;
        }
        self.inner.store.complete_cleanup()?;

        guard.epoch = guard.epoch.saturating_add(1);
        guard.clear_secrets();
        guard.kind = SessionStateKind::LoggedOut;
        Ok(())
    }
}

fn verify_active_binding(
    guard: &SessionState,
    binding: &SessionBinding,
) -> Result<(), SessionError> {
    match guard.kind {
        SessionStateKind::CleanupPending => return Err(SessionError::CleanupPending),
        SessionStateKind::Expired => return Err(SessionError::SessionExpired),
        SessionStateKind::SignedOut | SessionStateKind::LoggedOut => {
            return Err(SessionError::NotAuthenticated);
        }
        SessionStateKind::Active => {}
    }
    if guard.dsid.as_ref() != Some(&binding.dsid) || guard.generation != binding.generation {
        return Err(SessionError::AccountMismatch);
    }
    if !guard.cookies.has_auth_token() {
        return Err(SessionError::MissingRequiredCookies);
    }
    Ok(())
}

fn build_validate_url(region: Region, client_id: &str) -> Result<ValidatedUrl, SessionError> {
    let validate_url_str = format!(
        "{}/setup/ws/1/validate?clientBuildNumber={CLIENT_BUILD_NUMBER}&clientMasteringNumber={CLIENT_MASTERING_NUMBER}&clientId={client_id}&clientVersion=2.1",
        region.setup_url()
    );
    Ok(validate(&validate_url_str, RequestScope::Session(region))?)
}

async fn await_coalesced_refresh(
    rx: &mut watch::Receiver<Option<Result<SessionSummary, SessionError>>>,
    cancel: CancellationToken,
) -> Result<SessionSummary, SessionError> {
    loop {
        if let Some(res) = *rx.borrow() {
            return res;
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(SessionError::Cancelled),
            changed = rx.changed() => {
                if changed.is_err() {
                    return Err(SessionError::SessionInvalidated);
                }
            }
        }
    }
}

/// Generates a random RFC 4122 version-4 UUID string for Apple `clientId` / `X-Apple-Frame-Id`.
pub fn generate_client_id() -> Result<String, SessionError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| SessionError::Conflict)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let mut hex = String::with_capacity(36);
    for (idx, b) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            hex.push('-');
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(hex)
}

fn is_valid_client_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
