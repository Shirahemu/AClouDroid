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
    LibraryPageRequest, MasterPayload, MediaDownloadRequest, MediaSink, PaginationLimits,
    PhotoAlbum, PhotoAlbumRelation, PhotoChangesPage, PhotoItem, PhotoPage, PhotosError,
    PhotosService, PhotosServiceContext, RecentlyDeletedIds, RecentlyDeletedPageRequest,
    RefreshUrlsRequest, RefreshUrlsResult, RefreshedUrls, SmartAlbumPageRequest, ZoneStatus,
};
use icloud_session::{
    SessionBinding, SessionError, SessionHandle, SessionHttpClient, SessionSeed, SessionStateKind,
    SessionStore, generate_client_id,
};
use icloud_transport::{CancellationToken, Transport};
use icloud_types::Region;

use crate::contract::{
    FacadeAlbum, FacadeAlbumAssetsPage, FacadeAlbumRelation, FacadeLimits, FacadeMasterPayload,
    FacadeMediaDownloadRequest, FacadeMediaDownloadResult, FacadePhotoChangesPage, FacadePhotoItem,
    FacadePhotoPage, FacadeRefreshUrlsResult, FacadeRefreshedMediaHandles,
    FacadeSecondFactorChallenge, FacadeSessionStatus, MediaVariant, SignInOutcome,
};
use crate::error::FacadeError;
use crate::registry::MediaHandleRegistry;
use crate::transport::{
    AbortRecorder, BindingCheckedMediaSink, FacadeLifecycleState, MediaHttpClient,
    SessionBoundPhotosTransport, verify_binding_current,
};

/// Owned, concurrency-safe, read-only account + Photos facade bound to one explicit [`Region`].
///
/// Design invariants:
/// - No global mutable state; callers own the facade instance.
/// - Never exports raw cookies, HTTP headers, DSIDs, `ckdatabasews` URLs, or signed CDN URLs.
/// - Never uses [`icloud_photos::SessionCookieSet`] as a production credential provider.
/// - Every authenticated Photos JSON call executes exclusively through
///   [`SessionHandle::execute_account_request`] with mandatory `(dsid, generation)` binding.
/// - Every signed CDN media download executes strictly in `CookieFree` scope with
///   `IdentityOnly` encoding and zero session credentials.
/// - Active binding is checked at start, during streaming, before atomic `MediaSink::commit`,
///   and before publishing any JSON or CDN result. Logout, revocation, and account switch
///   cancel in-flight work and prevent stale results from committing.
pub struct AccountPhotosFacade<A, C, M, St> {
    region: Region,
    auth_client: Arc<A>,
    session: SessionHandle<C, St>,
    media_client: Arc<M>,
    limits: FacadeLimits,
    lifecycle: Arc<Mutex<FacadeLifecycleState>>,
    auth_flow: tokio::sync::Mutex<Option<WebAuthFlow<A>>>,
    auth_cancel: Mutex<CancellationToken>,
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
            auth_flow: tokio::sync::Mutex::new(None),
            auth_cancel: Mutex::new(CancellationToken::new()),
        })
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
            .auth_flow
            .try_lock()
            .map(|g| g.is_some())
            .unwrap_or(true);
        FacadeSessionStatus {
            summary: self.session.summary(),
            auth_in_progress,
        }
    }

    /// Cancels any pending authentication/2FA flow and clears transient auth tokens.
    pub fn cancel_sign_in(&self) {
        if let Ok(mut cancel_guard) = self.auth_cancel.lock() {
            cancel_guard.cancel();
            *cancel_guard = CancellationToken::new();
        }
        if let Ok(mut flow_guard) = self.auth_flow.try_lock()
            && let Some(mut flow) = flow_guard.take()
        {
            flow.cancel();
        }
    }

    /// Begins direct IDMS Web SRP-6a sign-in for the facade's explicit [`Region`].
    ///
    /// - Consumes `password` immediately for SRP proof derivation.
    /// - On [`AuthOutcome::Authenticated`], atomically establishes the [`SessionSeed`] in
    ///   [`SessionHandle`], cancels prior-generation work, and returns a JNI-safe status.
    /// - On [`AuthOutcome::NeedSecondFactor`], retains the owned [`WebAuthFlow`] for explicit
    ///   [`Self::request_sms_code`] / [`Self::verify_second_factor`] follow-up.
    /// - Never auto-dispatches SMS and never exposes raw cookies/tokens/URLs.
    pub async fn begin_sign_in(
        &self,
        apple_id: &str,
        password: SecretPassword,
        cancel: CancellationToken,
    ) -> Result<SignInOutcome, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }
        if self.session.summary().state == SessionStateKind::CleanupPending {
            return Err(FacadeError::CleanupPending);
        }

        let op_cancel = self.fresh_auth_cancel();
        let mut flow_guard = self.auth_flow.lock().await;
        if let Some(mut prev) = flow_guard.take() {
            prev.cancel();
        }

        let mut flow = WebAuthFlow::new(Arc::clone(&self.auth_client));
        let req_cancel = CancellationToken::new();
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                req_cancel.cancel();
                flow.cancel();
                return Err(FacadeError::Cancelled);
            }
            () = op_cancel.cancelled() => {
                req_cancel.cancel();
                flow.cancel();
                return Err(FacadeError::Cancelled);
            }
            res = flow.begin(apple_id, password, self.region, req_cancel.clone()) => res?,
        };

        if cancel.is_cancelled() || op_cancel.is_cancelled() {
            flow.cancel();
            return Err(FacadeError::Cancelled);
        }

        match outcome {
            AuthOutcome::NeedSecondFactor(challenge) => {
                *flow_guard = Some(flow);
                Ok(SignInOutcome::SecondFactorRequired(challenge.into()))
            }
            AuthOutcome::RecoveryRequired(reason) => Ok(SignInOutcome::RecoveryRequired(reason)),
            AuthOutcome::Authenticated(seed) => {
                drop(flow_guard);
                let status = self.establish_seed(*seed)?;
                Ok(SignInOutcome::Authenticated(status))
            }
        }
    }

    /// Explicitly requests an SMS 2FA code for a caller-chosen `phone_id` from the pending
    /// [`crate::FacadeSecondFactorChallenge`]. Never auto-selects a phone.
    pub async fn request_sms_code(
        &self,
        phone_id: u32,
        cancel: CancellationToken,
    ) -> Result<FacadeSecondFactorChallenge, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }
        let op_cancel = self.current_auth_cancel();
        let mut flow_guard = self.auth_flow.lock().await;
        let Some(flow) = flow_guard.as_mut() else {
            return Err(FacadeError::Auth(icloud_auth::AuthError::InvalidState));
        };

        let req_cancel = CancellationToken::new();
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                req_cancel.cancel();
                return Err(FacadeError::Cancelled);
            }
            () = op_cancel.cancelled() => {
                req_cancel.cancel();
                return Err(FacadeError::Cancelled);
            }
            res = flow.request_sms(phone_id, req_cancel.clone()) => res,
        };
        result
            .map(FacadeSecondFactorChallenge::from)
            .map_err(FacadeError::from)
    }

    /// Submits a 2FA verification code using the caller-selected [`VerificationMethod`].
    ///
    /// On success, establishes the resulting [`SessionSeed`] in [`SessionHandle`] and clears
    /// all transient auth state.
    pub async fn verify_second_factor(
        &self,
        code: &str,
        method: VerificationMethod,
        cancel: CancellationToken,
    ) -> Result<SignInOutcome, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }
        let op_cancel = self.current_auth_cancel();
        let mut flow_guard = self.auth_flow.lock().await;
        let Some(flow) = flow_guard.as_mut() else {
            return Err(FacadeError::Auth(icloud_auth::AuthError::InvalidState));
        };

        let req_cancel = CancellationToken::new();
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                req_cancel.cancel();
                return Err(FacadeError::Cancelled);
            }
            () = op_cancel.cancelled() => {
                req_cancel.cancel();
                return Err(FacadeError::Cancelled);
            }
            res = flow.verify_code(code, method, req_cancel.clone()) => res?,
        };

        if cancel.is_cancelled() || op_cancel.is_cancelled() {
            if let Some(mut f) = flow_guard.take() {
                f.cancel();
            }
            return Err(FacadeError::Cancelled);
        }

        match outcome {
            AuthOutcome::NeedSecondFactor(challenge) => {
                Ok(SignInOutcome::SecondFactorRequired(challenge.into()))
            }
            AuthOutcome::RecoveryRequired(reason) => {
                let _ = flow_guard.take();
                Ok(SignInOutcome::RecoveryRequired(reason))
            }
            AuthOutcome::Authenticated(seed) => {
                let _ = flow_guard.take();
                drop(flow_guard);
                let status = self.establish_seed(*seed)?;
                Ok(SignInOutcome::Authenticated(status))
            }
        }
    }

    /// Connects an externally obtained [`AuthOutcome`] into [`SessionHandle`] without exposing
    /// [`SessionSeed`] or raw credentials across the facade boundary.
    pub fn accept_auth_outcome(&self, outcome: AuthOutcome) -> Result<SignInOutcome, FacadeError> {
        match outcome {
            AuthOutcome::NeedSecondFactor(challenge) => {
                Ok(SignInOutcome::SecondFactorRequired(challenge.into()))
            }
            AuthOutcome::RecoveryRequired(reason) => Ok(SignInOutcome::RecoveryRequired(reason)),
            AuthOutcome::Authenticated(seed) => {
                let status = self.establish_seed(*seed)?;
                Ok(SignInOutcome::Authenticated(status))
            }
        }
    }

    /// Establishes (or switches to) an authenticated session from a validated [`SessionSeed`].
    ///
    /// - Rejects region mismatches (`RegionMismatch`) and invalid `ckdatabasews` endpoints
    ///   (`InvalidEndpoint`) fail-closed **before** mutating session state.
    /// - Cancels any in-flight JSON requests, CDN downloads, and pending auth flow from the
    ///   prior session, clears cached [`crate::MediaHandle`]s, and bumps session generation.
    pub fn establish_seed(&self, seed: SessionSeed) -> Result<FacadeSessionStatus, FacadeError> {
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

        let client_id = seed.client_id.clone();

        // Cancel any pending auth flow and invalidate prior-generation work before switching.
        self.cancel_sign_in();
        if let Ok(mut guard) = self.lifecycle.lock() {
            guard.invalidate_current();
        }

        let summary = self.session.establish(seed)?;
        let binding = self
            .session
            .active_binding()
            .ok_or(FacadeError::SessionInvalidated)?;

        if let Ok(mut guard) = self.lifecycle.lock() {
            guard.activate(binding, client_id);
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

    /// Restores a previously persisted session via staged `/setup/ws/1/validate` verification.
    pub async fn restore_session(
        &self,
        cancel: CancellationToken,
    ) -> Result<FacadeSessionStatus, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }
        let summary = self.session.restore_from_store(cancel).await?;
        let binding = self
            .session
            .active_binding()
            .ok_or(FacadeError::SessionInvalidated)?;
        let client_id = generate_client_id()?;

        if let Ok(mut guard) = self.lifecycle.lock() {
            guard.activate(binding, client_id);
        }

        Ok(FacadeSessionStatus {
            summary,
            auth_in_progress: false,
        })
    }

    /// Runs a single-flight `/setup/ws/1/validate` refresh on the active session.
    ///
    /// Routine cookie or endpoint rotation preserves `generation`; confirmed expiration or
    /// invalidation immediately cancels active work and clears cached media handles.
    pub async fn refresh_session(
        &self,
        cancel: CancellationToken,
    ) -> Result<FacadeSessionStatus, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }
        match self.session.refresh(cancel).await {
            Ok(summary) => Ok(FacadeSessionStatus {
                summary,
                auth_in_progress: self
                    .auth_flow
                    .try_lock()
                    .map(|g| g.is_some())
                    .unwrap_or(true),
            }),
            Err(err) => {
                if matches!(
                    err,
                    SessionError::SessionExpired
                        | SessionError::SessionInvalidated
                        | SessionError::CleanupPending
                        | SessionError::NotAuthenticated
                        | SessionError::Storage(_)
                ) && let Ok(mut guard) = self.lifecycle.lock()
                {
                    guard.invalidate_current();
                }
                Err(FacadeError::from(err))
            }
        }
    }

    /// Signs out of the active session: immediately cancels all in-flight JSON, CDN, and auth
    /// operations, clears cached media handles, zeroizes local secrets, and completes durable
    /// logout cleanup through [`SessionHandle::logout`].
    pub async fn logout(&self, cancel: CancellationToken) -> Result<(), FacadeError> {
        self.cancel_sign_in();
        if let Ok(mut guard) = self.lifecycle.lock() {
            guard.invalidate_current();
        }
        self.session.logout(cancel).await.map_err(FacadeError::from)
    }

    /// Retries a pending durable logout cleanup when in `CleanupPending`.
    pub fn retry_cleanup(&self) -> Result<FacadeSessionStatus, FacadeError> {
        self.cancel_sign_in();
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
    /// in strict `CookieFree` scope into a caller-owned atomic [`MediaSink`].
    ///
    /// - Resolves the [`crate::MediaHandle`] only if it belongs to the currently active
    ///   `(dsid, generation)` binding; stale/cross-generation/post-logout handles fail closed
    ///   with [`FacadeError::StaleMediaHandle`] or [`FacadeError::SessionInvalidated`] and call
    ///   `sink.abort()` without making any network call.
    /// - Wraps `sink` in [`BindingCheckedMediaSink`] so logout, revocation, or account switch
    ///   during streaming or immediately before `commit()` aborts the sink and prevents stale
    ///   downloads from committing.
    pub async fn download_media<Sink: MediaSink>(
        &self,
        req: FacadeMediaDownloadRequest,
        cancel: CancellationToken,
        sink: Sink,
    ) -> Result<FacadeMediaDownloadResult<Sink::Output>, FacadeError> {
        if cancel.is_cancelled() {
            sink.abort();
            return Err(FacadeError::Cancelled);
        }

        let op = match self.prepare_photos_op(&cancel) {
            Ok(op) => op,
            Err(err) => {
                sink.abort();
                return Err(err);
            }
        };

        let signed_url = {
            let guard = self.lifecycle.lock().map_err(|_| FacadeError::Cancelled)?;
            if guard.active_binding.as_ref() != Some(&op.binding) {
                drop(guard);
                sink.abort();
                return Err(FacadeError::SessionInvalidated);
            }
            if req.handle.generation() != op.binding.generation() {
                drop(guard);
                sink.abort();
                return Err(FacadeError::SessionInvalidated);
            }
            match guard.media_handles.resolve(req.handle, &op.binding) {
                Some(url) => url,
                None => {
                    drop(guard);
                    sink.abort();
                    return Err(FacadeError::StaleMediaHandle);
                }
            }
        };

        let guarded_sink = BindingCheckedMediaSink::new(
            sink,
            self.session.clone(),
            Arc::clone(&self.lifecycle),
            op.binding.clone(),
            cancel.clone(),
            op.binding_cancel.clone(),
            op.abort_recorder.clone(),
        );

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
            .download_media(media_req, cancel.clone(), guarded_sink)
            .await
        {
            // `BindingCheckedMediaSink::commit` already linearized atomic publication under
            // `SessionHandle::try_commit_bound` strictly before any concurrent transition.
            Ok(dl) => Ok(FacadeMediaDownloadResult {
                generation,
                output: dl.output,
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
    // Internal lifecycle binding helpers
    // -------------------------------------------------------------------------

    fn fresh_auth_cancel(&self) -> CancellationToken {
        let next = CancellationToken::new();
        if let Ok(mut guard) = self.auth_cancel.lock() {
            guard.cancel();
            *guard = next.clone();
        }
        next
    }

    fn current_auth_cancel(&self) -> CancellationToken {
        self.auth_cancel
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| CancellationToken::new())
    }

    /// Captures and validates the active `(dsid, generation)` binding, `ckdatabasews` endpoint,
    /// `PhotosServiceContext`, and lifecycle-bound [`SessionBoundPhotosTransport`] at operation start.
    fn prepare_photos_op(
        &self,
        cancel: &CancellationToken,
    ) -> Result<PreparedPhotosOp, FacadeError> {
        if cancel.is_cancelled() {
            return Err(FacadeError::Cancelled);
        }

        let summary = self.session.summary();
        if summary.region != self.region {
            return Err(FacadeError::RegionMismatch);
        }

        let Some(binding) = self.session.active_binding() else {
            return Err(match summary.state {
                SessionStateKind::CleanupPending => FacadeError::CleanupPending,
                SessionStateKind::Expired => FacadeError::SessionExpired,
                SessionStateKind::SignedOut | SessionStateKind::LoggedOut => {
                    FacadeError::NotAuthenticated
                }
                SessionStateKind::Active => FacadeError::SessionInvalidated,
            });
        };

        let endpoints = self
            .session
            .endpoints()
            .ok_or(FacadeError::NotAuthenticated)?;
        let ck_url = endpoints
            .ck_database
            .ok_or(FacadeError::PhotosEndpointUnavailable)?;

        let (binding_cancel, client_id) = {
            let mut guard = self
                .lifecycle
                .lock()
                .map_err(|_| FacadeError::SessionInvalidated)?;
            if guard.active_binding.as_ref() != Some(&binding) {
                // SessionHandle was established/switched directly without going through
                // establish_seed; synchronize lifecycle state cleanly while invalidating any
                // prior binding's in-flight work and media handles.
                let client_id = generate_client_id()?;
                let next_cancel = guard.activate(binding.clone(), client_id.clone());
                (next_cancel, client_id)
            } else {
                let client_id = match guard.client_id.clone() {
                    Some(id) => id,
                    None => {
                        let id = generate_client_id()?;
                        guard.client_id = Some(id.clone());
                        id
                    }
                };
                (guard.binding_cancel.clone(), client_id)
            }
        };

        let context = PhotosServiceContext::new(
            self.region,
            ck_url.url().as_str(),
            binding.dsid().as_str(),
            client_id,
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
            binding.clone(),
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
            binding,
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
    /// `logout`, `401`/`421` revocation, and account switch via `SessionHandle::try_commit_bound`.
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

                let committed = self.session.try_commit_bound(
                    &op.binding,
                    cancel,
                    || -> Result<U, FacadeError> {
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
                    },
                );

                match committed {
                    Ok(inner) => inner,
                    Err(session_err) => {
                        if !matches!(session_err, SessionError::Cancelled)
                            && let Ok(mut guard) = self.lifecycle.lock()
                        {
                            guard.invalidate_if_matching(&op.binding);
                        }
                        Err(match session_err {
                            SessionError::Cancelled => FacadeError::Cancelled,
                            SessionError::SessionExpired => FacadeError::SessionExpired,
                            SessionError::CleanupPending => FacadeError::CleanupPending,
                            SessionError::NotAuthenticated
                            | SessionError::SessionInvalidated
                            | SessionError::AccountMismatch => FacadeError::SessionInvalidated,
                            other => FacadeError::from(other),
                        })
                    }
                }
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
            .auth_flow
            .try_lock()
            .map(|g| g.is_some())
            .unwrap_or(true);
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
