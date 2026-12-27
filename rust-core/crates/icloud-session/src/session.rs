//! Concurrency-safe, owned iCloud account/session state machine.
//!
//! Design invariants:
//! - No global mutable session pointer; callers own [`SessionHandle`] values and multiple
//!   isolated sessions/accounts may coexist in the same process.
//! - Region selection is explicit (`Region::Global` or `Region::MainlandChina`); this crate
//!   never performs silent cross-region fallback.
//! - Credential scope is strictly separated from endpoint discovery and cookie-free transfers.
//! - Single-flight `/setup/ws/1/validate` refresh prevents retry storms and checks a monotonic
//!   invalidation epoch before committing, preventing session resurrection after logout or
//!   account replacement.
//! - UI-safe [`SessionSummary`] never exposes cookies, DSIDs, or raw Apple URLs.

use std::fmt;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use icloud_policy::{RequestScope, validate};
use icloud_transport::{
    CancellationToken, Method, Request, RequestBody, SafeHeaderName, SecretValue,
    SessionCredentials,
};
use icloud_types::Region;
use tokio::sync::watch;

use crate::client::SessionHttpClient;
use crate::cookies::{COOKIE_WEBAUTH_HSA_TRUST, CookieSet};
use crate::endpoints::{Dsid, ServiceEndpoints, parse_and_validate_setup_response};
use crate::error::SessionError;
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
    epoch: u64,
    done_rx: watch::Receiver<Option<Result<SessionSummary, SessionError>>>,
    flight_cancel: CancellationToken,
}

struct SessionState {
    kind: SessionStateKind,
    region: Region,
    generation: u64,
    /// Monotonic invalidation epoch bumped on establish, logout, and clear.
    epoch: u64,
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
}

struct SessionInner<C, S> {
    client: Arc<C>,
    store: Arc<S>,
    state: Mutex<SessionState>,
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
    /// [`SessionStateKind::CleanupPending`] and blocks restoration or new sign-in until
    /// [`Self::retry_cleanup`] succeeds.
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
                state: Mutex::new(SessionState {
                    kind,
                    region,
                    generation: 0,
                    epoch: 0,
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

    /// Returns a copy of the bound account DSID when active (redacted in `Debug`).
    pub fn account_dsid(&self) -> Option<Dsid> {
        let guard = self.inner.state.lock().ok()?;
        if guard.kind == SessionStateKind::Active {
            guard.dsid.clone()
        } else {
            None
        }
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

    /// Establishes an active session from a validated [`SessionSeed`] (produced by
    /// `icloud-auth` after `/setup/ws/1/accountLogin`).
    ///
    /// Persists atomically to [`SessionStore`] *before* committing in-memory active state so
    /// a storage failure never leaves a partial valid session. Increments `generation` and
    /// invalidates any prior in-flight refresh.
    pub fn establish(&self, seed: SessionSeed) -> Result<SessionSummary, SessionError> {
        if !seed.cookies.has_auth_token() {
            return Err(SessionError::MissingRequiredCookies);
        }
        if !is_valid_client_id(&seed.client_id) {
            return Err(SessionError::InvalidValidationResponse);
        }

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
        self.inner.store.save_atomic(&record)?;

        // Cancel any stale in-flight refresh from a prior account/session.
        if let Some(in_flight) = guard.in_flight.take() {
            in_flight.flight_cancel.cancel();
        }

        guard.epoch = guard.epoch.saturating_add(1);
        guard.generation = next_generation;
        guard.kind = SessionStateKind::Active;
        guard.dsid = Some(seed.dsid);
        guard.cookies = seed.cookies;
        guard.endpoints = seed.endpoints;
        guard.client_id = seed.client_id;

        Ok(guard.summary())
    }

    /// Restores a previously stored session record and validates it against Apple's regional
    /// `/setup/ws/1/validate` endpoint.
    ///
    /// Fails closed if a cleanup marker is pending, if the stored region mismatches, if
    /// required cookies are absent, or if `/validate` rejects the session.
    pub async fn restore_from_store(
        &self,
        cancel: CancellationToken,
    ) -> Result<SessionSummary, SessionError> {
        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }
        if self.inner.store.is_cleanup_pending()? {
            if let Ok(mut guard) = self.inner.state.lock() {
                guard.kind = SessionStateKind::CleanupPending;
            }
            return Err(SessionError::CleanupPending);
        }

        let Some(record) = self.inner.store.load()? else {
            return Err(SessionError::NotAuthenticated);
        };

        let cookies = CookieSet::parse_cookie_header(record.cookie_header.expose_secret())?;
        if !cookies.has_auth_token() {
            return Err(SessionError::MissingRequiredCookies);
        }
        if !is_valid_client_id(&record.client_id) {
            return Err(SessionError::InvalidValidationResponse);
        }

        {
            let mut guard = self
                .inner
                .state
                .lock()
                .map_err(|_| SessionError::Conflict)?;
            if record.region != guard.region {
                return Err(SessionError::RegionMismatch);
            }
            if let Some(in_flight) = guard.in_flight.take() {
                in_flight.flight_cancel.cancel();
            }
            guard.epoch = guard.epoch.saturating_add(1);
            guard.generation = record.generation.max(guard.generation.saturating_add(1));
            guard.kind = SessionStateKind::Active;
            guard.dsid = Some(record.dsid);
            guard.cookies = cookies;
            guard.endpoints = ServiceEndpoints::default();
            guard.client_id = record.client_id;
        }

        match self.refresh(cancel).await {
            Ok(summary) => Ok(summary),
            Err(err) => {
                if let Ok(mut guard) = self.inner.state.lock()
                    && guard.endpoints.ck_database.is_none()
                    && guard.kind == SessionStateKind::Active
                {
                    guard.clear_secrets();
                    guard.kind = SessionStateKind::Expired;
                }
                Err(err)
            }
        }
    }

    /// Performs a single-flight `/setup/ws/1/validate` refresh for the active session.
    ///
    /// - Concurrent callers coalesce onto a single network request (no retry storms).
    /// - Never performs silent cross-region fallback.
    /// - Checks the invalidation epoch before committing so logout or account switch during
    ///   an in-flight refresh can never resurrect the old session.
    /// - Routine cookie rotation does not bump `generation`.
    pub async fn refresh(&self, cancel: CancellationToken) -> Result<SessionSummary, SessionError> {
        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled);
        }

        enum RefreshAction {
            Wait(watch::Receiver<Option<Result<SessionSummary, SessionError>>>),
            Lead {
                captured_epoch: u64,
                region: Region,
                bound_dsid: Dsid,
                client_id: String,
                cookie_header: SecretValue,
                flight_cancel: CancellationToken,
                done_tx: watch::Sender<Option<Result<SessionSummary, SessionError>>>,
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

                let flight_cancel = CancellationToken::new();
                let (done_tx, done_rx) = watch::channel(None);
                let epoch = guard.epoch;
                guard.in_flight = Some(InFlightRefresh {
                    epoch,
                    done_rx,
                    flight_cancel: flight_cancel.clone(),
                });

                RefreshAction::Lead {
                    captured_epoch: epoch,
                    region: guard.region,
                    bound_dsid,
                    client_id: guard.client_id.clone(),
                    cookie_header,
                    flight_cancel,
                    done_tx,
                }
            }
        };

        let (captured_epoch, region, bound_dsid, client_id, cookie_header, flight_cancel, done_tx) =
            match action {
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
                    done_tx,
                } => (
                    captured_epoch,
                    region,
                    bound_dsid,
                    client_id,
                    cookie_header,
                    flight_cancel,
                    done_tx,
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

        // Clear in-flight slot and notify any coalesced waiters.
        if let Ok(mut guard) = self.inner.state.lock()
            && guard
                .in_flight
                .as_ref()
                .is_some_and(|f| f.epoch == captured_epoch)
        {
            guard.in_flight = None;
        }
        let _ = done_tx.send(Some(result));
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
        let validate_url_str = format!(
            "{}/setup/ws/1/validate?clientBuildNumber={CLIENT_BUILD_NUMBER}&clientMasteringNumber={CLIENT_MASTERING_NUMBER}&clientId={client_id}&clientVersion=2.1",
            region.setup_url()
        );
        let validated_url = validate(&validate_url_str, RequestScope::Session(region))?;
        let creds = SessionCredentials::new()
            .with_cookie(cookie_header)
            .with_region_origin(true);

        let request = Request::post(validated_url)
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

        // Classify HTTP status before touching state.
        match response.status {
            200 => {}
            401 | 421 => {
                let mut guard = self
                    .inner
                    .state
                    .lock()
                    .map_err(|_| SessionError::Conflict)?;
                if guard.epoch != captured_epoch || guard.kind != SessionStateKind::Active {
                    return Err(SessionError::SessionInvalidated);
                }
                guard.kind = SessionStateKind::Expired;
                return Err(SessionError::SessionExpired);
            }
            409 => return Err(SessionError::Conflict),
            429 => return Err(SessionError::RateLimited),
            status => return Err(SessionError::HttpStatus(status)),
        }

        if response.final_scope != RequestScope::Session(region) {
            return Err(SessionError::RegionMismatch);
        }

        let payload = parse_and_validate_setup_response(&response.body, region)?;
        if payload.dsid != bound_dsid {
            return Err(SessionError::AccountMismatch);
        }

        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;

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
        let mut cookies_changed = next_cookies.apply_set_cookies(&response.set_cookies)?;
        if let Some(first_trust) = payload.trust_tokens.first()
            && next_cookies.set(COOKIE_WEBAUTH_HSA_TRUST, first_trust.expose_secret())?
        {
            cookies_changed = true;
        }
        if !next_cookies.has_auth_token() {
            return Err(SessionError::MissingRequiredCookies);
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
            self.inner.store.save_atomic(&record)?;
            guard.cookies = next_cookies;
        }

        guard.endpoints = payload.endpoints;
        Ok(guard.summary())
    }

    /// Builds an authenticated `Session(region)` request bound to this session's account and
    /// explicit region.
    ///
    /// Fails closed if the session is not active, missing required auth token, or if
    /// `expected_dsid` does not match the bound account.
    pub fn build_session_request(
        &self,
        method: Method,
        raw_url: &str,
        body: RequestBody,
        expected_dsid: Option<&Dsid>,
        cancel: CancellationToken,
    ) -> Result<Request, SessionError> {
        let (region, cookie_header) = {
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
            if let Some(expected) = expected_dsid
                && guard.dsid.as_ref() != Some(expected)
            {
                return Err(SessionError::AccountMismatch);
            }
            if !guard.cookies.has_auth_token() {
                return Err(SessionError::MissingRequiredCookies);
            }
            let Some(cookie_header) = guard.cookies.to_cookie_header()? else {
                return Err(SessionError::MissingRequiredCookies);
            };
            (guard.region, cookie_header)
        };

        let validated_url = validate(raw_url, RequestScope::Session(region))?;
        let creds = SessionCredentials::new()
            .with_cookie(cookie_header)
            .with_region_origin(true);

        Ok(Request::builder(method, validated_url)
            .header(SafeHeaderName::UserAgent, DEFAULT_USER_AGENT)?
            .header(SafeHeaderName::Accept, "*/*")?
            .credentials(creds)
            .body(body)
            .cancellation(cancel)
            .build()?)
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

    /// Signs out of the session:
    /// 1. Marks durable cleanup pending in [`SessionStore`].
    /// 2. Immediately bumps the invalidation epoch, cancels any in-flight refresh, clears and
    ///    zeroizes in-memory secrets, and transitions to `CleanupPending`.
    /// 3. Performs a best-effort `POST /setup/ws/1/logout?trustBrowsers=false&allBrowsers=false`
    ///    using the snapshotted cookies (failures do not block local sign-out).
    /// 4. Completes cleanup in [`SessionStore`] and transitions to `LoggedOut`. If cleanup
    ///    completion fails, the handle stays in `CleanupPending` so restoration/new login is
    ///    blocked until [`Self::retry_cleanup`] succeeds.
    pub async fn logout(&self, cancel: CancellationToken) -> Result<(), SessionError> {
        self.inner.store.mark_cleanup_pending()?;

        let logout_snapshot = {
            let mut guard = self
                .inner
                .state
                .lock()
                .map_err(|_| SessionError::Conflict)?;

            if let Some(in_flight) = guard.in_flight.take() {
                in_flight.flight_cancel.cancel();
            }

            let snapshot = if guard.cookies.has_auth_token() {
                guard
                    .cookies
                    .to_cookie_header()
                    .ok()
                    .flatten()
                    .map(|cookie| (guard.region, guard.client_id.clone(), cookie))
            } else {
                None
            };

            guard.epoch = guard.epoch.saturating_add(1);
            guard.clear_secrets();
            guard.kind = SessionStateKind::CleanupPending;
            snapshot
        };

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

        self.retry_cleanup()
    }

    /// Retries completing a pending logout cleanup marker.
    pub fn retry_cleanup(&self) -> Result<(), SessionError> {
        self.inner.store.complete_cleanup()?;
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| SessionError::Conflict)?;
        guard.clear_secrets();
        guard.kind = SessionStateKind::LoggedOut;
        Ok(())
    }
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
