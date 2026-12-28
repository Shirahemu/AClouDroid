//! Lifecycle-bound [`PhotosTransport`] and concrete bounded [`FacadeMediaSink`].
//!
//! Security & lifecycle invariants:
//! - Authenticated CloudKit Photos JSON calls execute **exclusively** through
//!   [`SessionHandle::execute_account_request_bounded`] with a mandatory [`SessionBinding`]
//!   (`dsid` + `generation`) and pre-read `max_response_bytes` enforcement. Never exports raw
//!   cookies or raw headers, and never uses [`icloud_photos::SessionCookieSet`] as a production
//!   credential provider.
//! - Signed CDN media transfers execute strictly in [`RequestScope::CookieFree`] with
//!   `ResponseEncodingPolicy::IdentityOnly` and zero session credentials.
//! - Final synchronous publication (`FacadeMediaSink::commit` and JSON handle registration)
//!   holds a scoped `!Send` [`icloud_session::PublishPermit`] ONLY across the final local
//!   commit step (memory move / atomic `rename`), NEVER across `.await`, network I/O, or
//!   streaming reads. Arbitrary user callbacks are never executed under `publish_gate`.
//! - Global lock order: `publish_gate` -> `SessionInner::state` -> `SessionStore`, and
//!   `publish_gate` -> `FacadeLifecycleState`.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use icloud_photos::{
    ApiRequest, ApiResponse, BoxFuture, MediaChunkStream, MediaRequest, MediaSink, MediaSinkError,
    MediaStreamResponse, PhotosError, PhotosTransport, TransportMediaStream,
    validate_read_only_photos_api_url,
};
use icloud_policy::{RequestScope, Violation};
use icloud_session::{
    SessionBinding, SessionError, SessionHandle, SessionHttpClient, SessionStateKind, SessionStore,
    SessionStoreError,
};
use icloud_transport::{
    CancellationToken, Method, Request, RequestBody, SafeHeaderName, Transport,
};
use icloud_types::Region;

use crate::contract::{BoundedMediaDestination, PublishedMedia};
use crate::error::FacadeError;
use crate::registry::MediaHandleRegistry;

/// Shared lifecycle state owned by [`crate::AccountPhotosFacade`] and observed by
/// [`SessionBoundPhotosTransport`] and [`FacadeMediaSink`].
///
/// Never locked across `.await` points and never held while calling any [`SessionHandle`]
/// state transition method.
pub(crate) struct FacadeLifecycleState {
    pub(crate) active_binding: Option<SessionBinding>,
    pub(crate) binding_cancel: CancellationToken,
    pub(crate) media_handles: MediaHandleRegistry,
}

impl FacadeLifecycleState {
    pub(crate) fn new(max_media_handles: usize) -> Self {
        Self {
            active_binding: None,
            binding_cancel: CancellationToken::new(),
            media_handles: MediaHandleRegistry::new(max_media_handles),
        }
    }

    /// Cancels all in-flight work bound to the current generation and clears cached handles.
    pub(crate) fn invalidate_current(&mut self) {
        self.binding_cancel.cancel();
        self.binding_cancel = CancellationToken::new();
        self.active_binding = None;
        self.media_handles.clear();
    }

    /// Guarded monotonic install:
    /// - If `binding` already matches `active_binding`, returns its existing `binding_cancel`
    ///   without clearing handles.
    /// - If a strictly newer generation is already installed, rejects the stale install with
    ///   `Err(LifecycleAbortReason::SessionInvalidated)` so a late `establish`/`restore`/
    ///   `prepare` can never overwrite a newer session.
    /// - Otherwise cancels the prior binding's token, clears cached handles, and installs
    ///   `binding`.
    pub(crate) fn install_binding(
        &mut self,
        binding: SessionBinding,
    ) -> Result<CancellationToken, LifecycleAbortReason> {
        if let Some(current) = &self.active_binding {
            if *current == binding {
                return Ok(self.binding_cancel.clone());
            }
            if binding.generation() < current.generation() {
                return Err(LifecycleAbortReason::SessionInvalidated);
            }
        }
        self.binding_cancel.cancel();
        let next_cancel = CancellationToken::new();
        self.binding_cancel = next_cancel.clone();
        self.active_binding = Some(binding);
        self.media_handles.clear();
        Ok(next_cancel)
    }

    /// If `expected` is the currently tracked binding, cancels its token and clears its handles.
    pub(crate) fn invalidate_if_matching(&mut self, expected: &SessionBinding) {
        if self.active_binding.as_ref() == Some(expected) {
            self.invalidate_current();
        }
    }
}

/// Exact reason an in-flight Photos operation was aborted by lifecycle or binding checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LifecycleAbortReason {
    Cancelled,
    SessionInvalidated,
    SessionExpired,
    NotAuthenticated,
    CleanupPending,
    RegionMismatch,
    Session(SessionError),
}

impl LifecycleAbortReason {
    pub(crate) fn into_facade_error(self) -> FacadeError {
        match self {
            Self::Cancelled => FacadeError::Cancelled,
            Self::SessionInvalidated => FacadeError::SessionInvalidated,
            Self::SessionExpired => FacadeError::SessionExpired,
            Self::NotAuthenticated => FacadeError::NotAuthenticated,
            Self::CleanupPending => FacadeError::CleanupPending,
            Self::RegionMismatch => FacadeError::RegionMismatch,
            Self::Session(err) => FacadeError::from(err),
        }
    }
}

/// Shared per-operation abort recorder so `PhotosService` errors preserve the exact lifecycle
/// cause (`SessionInvalidated`, `SessionExpired`, `Cancelled`, `CleanupPending`, etc.).
#[derive(Clone, Default)]
pub(crate) struct AbortRecorder {
    reason: Arc<Mutex<Option<LifecycleAbortReason>>>,
}

impl AbortRecorder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record(&self, reason: LifecycleAbortReason) {
        if let Ok(mut guard) = self.reason.lock()
            && guard.is_none()
        {
            *guard = Some(reason);
        }
    }

    pub(crate) fn take(&self) -> Option<LifecycleAbortReason> {
        self.reason.lock().ok().and_then(|mut guard| guard.take())
    }
}

/// Compile-time separated async HTTP client for `RequestScope::CookieFree` CDN media transfers.
///
/// Production callers use [`icloud_transport::Transport`]. Tests inject a scripted `CookieFree`
/// media client without exposing test hooks on the production transport.
pub trait MediaHttpClient: Send + Sync {
    fn send_cookie_free_media(
        &self,
        req: MediaRequest,
    ) -> BoxFuture<'_, Result<MediaStreamResponse, PhotosError>>;
}

impl MediaHttpClient for Transport {
    fn send_cookie_free_media(
        &self,
        req: MediaRequest,
    ) -> BoxFuture<'_, Result<MediaStreamResponse, PhotosError>> {
        Box::pin(async move {
            let validated_url = req.url.as_validated_url().clone();
            if validated_url.scope() != RequestScope::CookieFree {
                return Err(PhotosError::InvalidInput(
                    "Signed media download must use CookieFree scope",
                ));
            }

            let mut builder = Request::get(validated_url)
                .header(SafeHeaderName::Accept, "*/*")?
                .identity_only()
                .max_response_bytes(req.max_response_bytes)?
                .cancellation(req.cancel);

            if let Some(range) = req.range {
                builder = builder.header(SafeHeaderName::Range, range.to_header_value())?;
            }

            let transport_req = builder.build()?;
            let response = self.send(transport_req).await?;
            let (head, stream) = response.into_parts();

            Ok(MediaStreamResponse {
                status: head.status(),
                final_scope: head.final_scope(),
                content_type: head.content_type().map(str::to_owned),
                content_length: head.content_length(),
                content_range: head.content_range(),
                retry_after_secs: head.retry_after().map(|d| d.as_secs()),
                stream: Box::new(TransportMediaStream::new(stream)),
            })
        })
    }
}

/// Checks whether `expected` is still the active `(dsid, generation)` binding in both
/// `SessionHandle` and `FacadeLifecycleState`.
///
/// If `SessionHandle` has diverged (e.g., direct revocation, logout, or account switch),
/// immediately invalidates the matching facade binding token so sibling tasks abort.
pub(crate) fn verify_binding_current<C, S>(
    session: &SessionHandle<C, S>,
    lifecycle: &Mutex<FacadeLifecycleState>,
    expected: &SessionBinding,
    binding_cancel: &CancellationToken,
) -> Result<(), LifecycleAbortReason>
where
    C: SessionHttpClient,
    S: SessionStore,
{
    if binding_cancel.is_cancelled() {
        return Err(LifecycleAbortReason::SessionInvalidated);
    }

    match session.active_binding() {
        Some(current) if current == *expected => {}
        Some(_) => {
            if let Ok(mut guard) = lifecycle.lock() {
                guard.invalidate_if_matching(expected);
            }
            return Err(LifecycleAbortReason::SessionInvalidated);
        }
        None => {
            if let Ok(mut guard) = lifecycle.lock() {
                guard.invalidate_if_matching(expected);
            }
            return Err(classify_inactive_session_state(session.summary().state));
        }
    }

    let lifecycle_matches = lifecycle
        .lock()
        .ok()
        .is_some_and(|guard| guard.active_binding.as_ref() == Some(expected));
    if !lifecycle_matches {
        return Err(LifecycleAbortReason::SessionInvalidated);
    }

    Ok(())
}

fn classify_inactive_session_state(state: SessionStateKind) -> LifecycleAbortReason {
    match state {
        SessionStateKind::CleanupPending => LifecycleAbortReason::CleanupPending,
        SessionStateKind::Expired => LifecycleAbortReason::SessionExpired,
        SessionStateKind::LoggedOut | SessionStateKind::SignedOut => {
            LifecycleAbortReason::SessionInvalidated
        }
        SessionStateKind::Active => LifecycleAbortReason::SessionInvalidated,
    }
}

/// Lifecycle-bound [`PhotosTransport`] bridging [`SessionHandle::execute_account_request_bounded`]
/// (authenticated regional JSON API calls with pre-read `max_response_bytes` and typed
/// `content_type`/`retry_after_secs`) and [`MediaHttpClient`] (`CookieFree` CDN media).
///
/// Never uses `SessionCookieSet` and never touches raw cookies or raw headers.
pub(crate) struct SessionBoundPhotosTransport<C, M, S> {
    region: Region,
    binding: SessionBinding,
    session: SessionHandle<C, S>,
    media_client: Arc<M>,
    lifecycle: Arc<Mutex<FacadeLifecycleState>>,
    binding_cancel: CancellationToken,
    abort_recorder: AbortRecorder,
}

impl<C, M, S> SessionBoundPhotosTransport<C, M, S>
where
    C: SessionHttpClient,
    M: MediaHttpClient,
    S: SessionStore,
{
    pub(crate) fn new(
        region: Region,
        binding: SessionBinding,
        session: SessionHandle<C, S>,
        media_client: Arc<M>,
        lifecycle: Arc<Mutex<FacadeLifecycleState>>,
        binding_cancel: CancellationToken,
        abort_recorder: AbortRecorder,
    ) -> Self {
        Self {
            region,
            binding,
            session,
            media_client,
            lifecycle,
            binding_cancel,
            abort_recorder,
        }
    }

    fn check_binding_and_cancel(&self, cancel: &CancellationToken) -> Result<(), PhotosError> {
        if cancel.is_cancelled() {
            self.abort_recorder.record(LifecycleAbortReason::Cancelled);
            return Err(PhotosError::Cancelled);
        }
        if let Err(reason) = verify_binding_current(
            &self.session,
            &self.lifecycle,
            &self.binding,
            &self.binding_cancel,
        ) {
            self.abort_recorder.record(reason);
            return Err(PhotosError::Cancelled);
        }
        Ok(())
    }

    fn handle_session_error(&self, err: SessionError) -> PhotosError {
        match err {
            SessionError::Cancelled => {
                self.abort_recorder.record(LifecycleAbortReason::Cancelled);
                PhotosError::Cancelled
            }
            SessionError::SessionExpired => {
                if let Ok(mut guard) = self.lifecycle.lock() {
                    guard.invalidate_if_matching(&self.binding);
                }
                self.abort_recorder
                    .record(LifecycleAbortReason::SessionExpired);
                PhotosError::AuthExpired { http_status: 401 }
            }
            SessionError::SessionInvalidated | SessionError::AccountMismatch => {
                if let Ok(mut guard) = self.lifecycle.lock() {
                    guard.invalidate_if_matching(&self.binding);
                }
                self.abort_recorder
                    .record(LifecycleAbortReason::SessionInvalidated);
                PhotosError::Cancelled
            }
            SessionError::CleanupPending => {
                if let Ok(mut guard) = self.lifecycle.lock() {
                    guard.invalidate_if_matching(&self.binding);
                }
                self.abort_recorder
                    .record(LifecycleAbortReason::CleanupPending);
                PhotosError::Cancelled
            }
            SessionError::NotAuthenticated => {
                if let Ok(mut guard) = self.lifecycle.lock() {
                    guard.invalidate_if_matching(&self.binding);
                }
                self.abort_recorder
                    .record(LifecycleAbortReason::NotAuthenticated);
                PhotosError::Cancelled
            }
            SessionError::RegionMismatch => {
                self.abort_recorder
                    .record(LifecycleAbortReason::RegionMismatch);
                PhotosError::Policy(Violation::WrongRegion)
            }
            SessionError::Policy(v) | SessionError::InvalidEndpoint(v) => PhotosError::Policy(v),
            SessionError::Transport(t) => PhotosError::from(t),
            other => {
                // `WriteFailed` is known-no-commit and preserves Active; `CommitUncertain` and
                // `CleanupFailed` fail closed and immediately cancel sibling operations.
                if matches!(
                    other,
                    SessionError::Storage(
                        SessionStoreError::CommitUncertain | SessionStoreError::CleanupFailed
                    )
                ) && let Ok(mut guard) = self.lifecycle.lock()
                {
                    guard.invalidate_if_matching(&self.binding);
                }
                self.abort_recorder
                    .record(LifecycleAbortReason::Session(other));
                PhotosError::Cancelled
            }
        }
    }
}

impl<C, M, S> fmt::Debug for SessionBoundPhotosTransport<C, M, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionBoundPhotosTransport")
            .field("region", &self.region)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl<C, M, S> PhotosTransport for SessionBoundPhotosTransport<C, M, S>
where
    C: SessionHttpClient + 'static,
    M: MediaHttpClient + 'static,
    S: SessionStore + 'static,
{
    fn send_json(&self, req: ApiRequest) -> BoxFuture<'_, Result<ApiResponse, PhotosError>> {
        Box::pin(async move {
            // 1. Check binding & cancellation at start.
            self.check_binding_and_cancel(&req.cancel)?;

            // 2. Defensively enforce read-only Photos endpoint + explicit region match.
            let url_region = validate_read_only_photos_api_url(&req.url)?;
            if url_region != self.region {
                self.abort_recorder
                    .record(LifecycleAbortReason::RegionMismatch);
                return Err(PhotosError::Policy(Violation::WrongRegion));
            }

            let req_cancel = CancellationToken::new();
            let raw_url = req.url.url().as_str().to_owned();
            let max_response_bytes = req.max_response_bytes;

            // 3. Execute exclusively via lifecycle-bound SessionHandle::execute_account_request_bounded
            //    with mandatory DSID + generation binding and pre-read max_response_bytes.
            let response = tokio::select! {
                biased;
                () = req.cancel.cancelled() => {
                    req_cancel.cancel();
                    self.abort_recorder.record(LifecycleAbortReason::Cancelled);
                    return Err(PhotosError::Cancelled);
                }
                () = self.binding_cancel.cancelled() => {
                    req_cancel.cancel();
                    self.abort_recorder.record(LifecycleAbortReason::SessionInvalidated);
                    return Err(PhotosError::Cancelled);
                }
                res = self.session.execute_account_request_bounded(
                    &self.binding,
                    Method::Post,
                    &raw_url,
                    RequestBody::json(req.body),
                    max_response_bytes,
                    req_cancel.clone(),
                ) => {
                    match res {
                        Ok(resp) => resp,
                        Err(err) => return Err(self.handle_session_error(err)),
                    }
                }
            };

            // 4. Reject any downgraded CookieFree or cross-region scope fail-closed.
            if response.final_scope != RequestScope::Session(self.region) {
                self.abort_recorder
                    .record(LifecycleAbortReason::RegionMismatch);
                return Err(PhotosError::Policy(Violation::UntrustedHost));
            }

            // 5. Defensive secondary check in case a test double ignored Request::max_response_bytes.
            if (response.body.len() as u64) > max_response_bytes {
                return Err(PhotosError::Transport(
                    icloud_transport::TransportError::ResponseTooLarge,
                ));
            }

            // 6. Re-verify binding & cancellation BEFORE publishing JSON response.
            self.check_binding_and_cancel(&req.cancel)?;

            Ok(ApiResponse {
                status: response.status,
                final_scope: response.final_scope,
                content_type: response.content_type,
                retry_after_secs: response.retry_after_secs,
                body: response.body,
            })
        })
    }

    fn send_media(
        &self,
        req: MediaRequest,
    ) -> BoxFuture<'_, Result<MediaStreamResponse, PhotosError>> {
        Box::pin(async move {
            // 1. Check binding & cancellation at start.
            self.check_binding_and_cancel(&req.cancel)?;

            // 2. Enforce CookieFree scope for signed CDN media transfers.
            if req.url.as_validated_url().scope() != RequestScope::CookieFree {
                return Err(PhotosError::InvalidInput(
                    "Signed media download must use CookieFree scope",
                ));
            }

            let caller_cancel = req.cancel.clone();
            let req_cancel = CancellationToken::new();
            let media_req = MediaRequest {
                url: req.url,
                range: req.range,
                max_response_bytes: req.max_response_bytes,
                cancel: req_cancel.clone(),
            };

            // 3. Execute CookieFree CDN request with immediate cancellation on logout/revoke/switch.
            let mut resp = tokio::select! {
                biased;
                () = caller_cancel.cancelled() => {
                    req_cancel.cancel();
                    self.abort_recorder.record(LifecycleAbortReason::Cancelled);
                    return Err(PhotosError::Cancelled);
                }
                () = self.binding_cancel.cancelled() => {
                    req_cancel.cancel();
                    self.abort_recorder.record(LifecycleAbortReason::SessionInvalidated);
                    return Err(PhotosError::Cancelled);
                }
                res = self.media_client.send_cookie_free_media(media_req) => res?,
            };

            if resp.final_scope != RequestScope::CookieFree {
                return Err(PhotosError::InvalidInput(
                    "media response did not execute in CookieFree scope",
                ));
            }

            // 4. Re-check binding BEFORE returning the media stream to the download loop.
            self.check_binding_and_cancel(&caller_cancel)?;

            // 5. Wrap the chunk stream so every chunk checks binding + cancellation.
            resp.stream = Box::new(BindingGuardedMediaStream {
                inner: resp.stream,
                session: self.session.clone(),
                lifecycle: Arc::clone(&self.lifecycle),
                binding: self.binding.clone(),
                caller_cancel,
                binding_cancel: self.binding_cancel.clone(),
                req_cancel,
                abort_recorder: self.abort_recorder.clone(),
            });

            Ok(resp)
        })
    }
}

/// Chunk stream wrapper that aborts immediately if caller cancels or the bound session
/// logs out, is revoked, or switches accounts while streaming.
struct BindingGuardedMediaStream<C, S> {
    inner: Box<dyn MediaChunkStream>,
    session: SessionHandle<C, S>,
    lifecycle: Arc<Mutex<FacadeLifecycleState>>,
    binding: SessionBinding,
    caller_cancel: CancellationToken,
    binding_cancel: CancellationToken,
    req_cancel: CancellationToken,
    abort_recorder: AbortRecorder,
}

impl<C, S> MediaChunkStream for BindingGuardedMediaStream<C, S>
where
    C: SessionHttpClient + 'static,
    S: SessionStore + 'static,
{
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, PhotosError>> {
        Box::pin(async move {
            if self.caller_cancel.is_cancelled() {
                self.req_cancel.cancel();
                self.abort_recorder.record(LifecycleAbortReason::Cancelled);
                return Err(PhotosError::Cancelled);
            }
            if let Err(reason) = verify_binding_current(
                &self.session,
                &self.lifecycle,
                &self.binding,
                &self.binding_cancel,
            ) {
                self.req_cancel.cancel();
                self.abort_recorder.record(reason);
                return Err(PhotosError::Cancelled);
            }

            let chunk = tokio::select! {
                biased;
                () = self.caller_cancel.cancelled() => {
                    self.req_cancel.cancel();
                    self.abort_recorder.record(LifecycleAbortReason::Cancelled);
                    return Err(PhotosError::Cancelled);
                }
                () = self.binding_cancel.cancelled() => {
                    self.req_cancel.cancel();
                    self.abort_recorder.record(LifecycleAbortReason::SessionInvalidated);
                    return Err(PhotosError::Cancelled);
                }
                res = self.inner.next_chunk() => res?,
            };

            if self.caller_cancel.is_cancelled() {
                self.req_cancel.cancel();
                self.abort_recorder.record(LifecycleAbortReason::Cancelled);
                return Err(PhotosError::Cancelled);
            }
            if let Err(reason) = verify_binding_current(
                &self.session,
                &self.lifecycle,
                &self.binding,
                &self.binding_cancel,
            ) {
                self.req_cancel.cancel();
                self.abort_recorder.record(reason);
                return Err(PhotosError::Cancelled);
            }

            Ok(chunk)
        })
    }
}

enum SinkStorage {
    InMemory(Vec<u8>),
    StagedFile {
        file: Option<File>,
        temp_path: PathBuf,
        final_path: PathBuf,
    },
}

impl SinkStorage {
    fn from_destination(dest: BoundedMediaDestination) -> Result<Self, FacadeError> {
        match dest {
            BoundedMediaDestination::InMemory => Ok(Self::InMemory(Vec::new())),
            BoundedMediaDestination::StagedFile {
                temp_path,
                final_path,
            } => {
                if temp_path.as_os_str().is_empty()
                    || final_path.as_os_str().is_empty()
                    || temp_path == final_path
                {
                    return Err(FacadeError::InvalidInput(
                        "StagedFile requires distinct non-empty temp_path and final_path",
                    ));
                }
                let file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&temp_path)
                    .map_err(|_| FacadeError::Photos(PhotosError::MediaSinkFailed))?;
                Ok(Self::StagedFile {
                    file: Some(file),
                    temp_path,
                    final_path,
                })
            }
        }
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), MediaSinkError> {
        match self {
            Self::InMemory(buf) => {
                buf.extend_from_slice(chunk);
                Ok(())
            }
            Self::StagedFile { file, .. } => {
                let Some(f) = file.as_mut() else {
                    return Err(MediaSinkError);
                };
                f.write_all(chunk).map_err(|_| MediaSinkError)
            }
        }
    }

    /// Flushes and syncs staged file bytes BEFORE acquiring `PublishPermit`.
    fn prepare_for_publish(&mut self) -> Result<(), MediaSinkError> {
        if let Self::StagedFile { file, .. } = self
            && let Some(mut f) = file.take()
        {
            f.flush().map_err(|_| MediaSinkError)?;
            f.sync_all().map_err(|_| MediaSinkError)?;
        }
        Ok(())
    }

    /// Executes ONLY the final synchronous local publication step while `PublishPermit` is held.
    fn publish_under_permit(self) -> Result<PublishedMedia, MediaSinkError> {
        match self {
            Self::InMemory(buf) => Ok(PublishedMedia::Bytes(Bytes::from(buf))),
            Self::StagedFile {
                file,
                temp_path,
                final_path,
            } => {
                drop(file);
                if fs::rename(&temp_path, &final_path).is_err() {
                    remove_temp_file(&temp_path);
                    return Err(MediaSinkError);
                }
                Ok(PublishedMedia::File { path: final_path })
            }
        }
    }

    fn cleanup_staging(self) {
        match self {
            Self::InMemory(mut buf) => buf.clear(),
            Self::StagedFile {
                file, temp_path, ..
            } => {
                drop(file);
                remove_temp_file(&temp_path);
            }
        }
    }
}

fn remove_temp_file(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Concrete, non-reentrant [`MediaSink`] owned by `icloud-photos-facade` that acquires a
/// scoped [`icloud_session::PublishPermit`] ONLY across the final synchronous local publish
/// step (in-memory move or atomic `fs::rename`), guaranteeing staging cleanup on failure,
/// cancellation, or session invalidation.
pub(crate) struct FacadeMediaSink<C, St> {
    storage: SinkStorage,
    session: SessionHandle<C, St>,
    lifecycle: Arc<Mutex<FacadeLifecycleState>>,
    binding: SessionBinding,
    caller_cancel: CancellationToken,
    binding_cancel: CancellationToken,
    abort_recorder: AbortRecorder,
    #[cfg(test)]
    test_under_permit_hook: Option<Box<dyn FnOnce() + Send>>,
}

impl<C, St> FacadeMediaSink<C, St> {
    pub(crate) fn new(
        destination: BoundedMediaDestination,
        session: SessionHandle<C, St>,
        lifecycle: Arc<Mutex<FacadeLifecycleState>>,
        binding: SessionBinding,
        caller_cancel: CancellationToken,
        binding_cancel: CancellationToken,
        abort_recorder: AbortRecorder,
    ) -> Result<Self, FacadeError> {
        let storage = SinkStorage::from_destination(destination)?;
        Ok(Self {
            storage,
            session,
            lifecycle,
            binding,
            caller_cancel,
            binding_cancel,
            abort_recorder,
            #[cfg(test)]
            test_under_permit_hook: None,
        })
    }
}

impl<C, St> MediaSink for FacadeMediaSink<C, St>
where
    C: SessionHttpClient,
    St: SessionStore,
{
    type Output = PublishedMedia;

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), MediaSinkError> {
        if self.caller_cancel.is_cancelled() {
            self.abort_recorder.record(LifecycleAbortReason::Cancelled);
            return Err(MediaSinkError);
        }
        if let Err(reason) = verify_binding_current(
            &self.session,
            &self.lifecycle,
            &self.binding,
            &self.binding_cancel,
        ) {
            self.abort_recorder.record(reason);
            return Err(MediaSinkError);
        }
        self.storage.write_chunk(chunk)
    }

    fn commit(mut self) -> Result<Self::Output, MediaSinkError> {
        // Flush/sync staged file BEFORE acquiring PublishPermit so I/O flushing never holds
        // the publication gate.
        if self.storage.prepare_for_publish().is_err() {
            self.storage.cleanup_staging();
            return Err(MediaSinkError);
        }

        let _permit = match self
            .session
            .acquire_publish_permit(&self.binding, &self.caller_cancel)
        {
            Ok(permit) => permit,
            Err(session_err) => {
                let reason = map_permit_error(session_err);
                if !matches!(session_err, SessionError::Cancelled)
                    && let Ok(mut guard) = self.lifecycle.lock()
                {
                    guard.invalidate_if_matching(&self.binding);
                }
                self.abort_recorder.record(reason);
                self.storage.cleanup_staging();
                return Err(MediaSinkError);
            }
        };

        // Lock order: publish_gate (held by _permit) -> FacadeLifecycleState.
        if self.binding_cancel.is_cancelled() {
            self.abort_recorder
                .record(LifecycleAbortReason::SessionInvalidated);
            self.storage.cleanup_staging();
            return Err(MediaSinkError);
        }
        let lifecycle_matches = self
            .lifecycle
            .lock()
            .ok()
            .is_some_and(|guard| guard.active_binding.as_ref() == Some(&self.binding));
        if !lifecycle_matches {
            self.abort_recorder
                .record(LifecycleAbortReason::SessionInvalidated);
            self.storage.cleanup_staging();
            return Err(MediaSinkError);
        }

        #[cfg(test)]
        if let Some(hook) = self.test_under_permit_hook.take() {
            hook();
        }

        // Only the final synchronous local publish step (memory move / atomic rename) runs
        // while `_permit` is held.
        self.storage.publish_under_permit()
    }

    fn abort(self) {
        self.storage.cleanup_staging();
    }
}

pub(crate) fn map_permit_error(session_err: SessionError) -> LifecycleAbortReason {
    match session_err {
        SessionError::Cancelled => LifecycleAbortReason::Cancelled,
        SessionError::SessionExpired => LifecycleAbortReason::SessionExpired,
        SessionError::CleanupPending => LifecycleAbortReason::CleanupPending,
        SessionError::NotAuthenticated
        | SessionError::SessionInvalidated
        | SessionError::AccountMismatch => LifecycleAbortReason::SessionInvalidated,
        other => LifecycleAbortReason::Session(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icloud_session::{CookieSet, Dsid, InMemorySessionStore, ServiceEndpoints, SessionSeed};
    use icloud_transport::TransportError;
    use std::time::Duration;

    struct NoopSessionClient;
    impl SessionHttpClient for NoopSessionClient {
        fn send<'a>(&'a self, _request: Request) -> icloud_session::SessionHttpFuture<'a> {
            Box::pin(async move {
                Ok(icloud_session::SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: Vec::new(),
                    body: Bytes::new(),
                })
            })
        }
    }

    struct ErrClient;
    impl SessionHttpClient for ErrClient {
        fn send<'a>(&'a self, _request: Request) -> icloud_session::SessionHttpFuture<'a> {
            Box::pin(async move { Err(TransportError::ProtocolError) })
        }
    }

    fn synth_seed(dsid: &str) -> Result<SessionSeed, Box<dyn std::error::Error>> {
        let mut cookies = CookieSet::new();
        cookies.set("X-APPLE-WEBAUTH-TOKEN", "tok-synth")?;
        Ok(SessionSeed {
            region: Region::Global,
            dsid: Dsid::parse(dsid)?,
            endpoints: ServiceEndpoints::default(),
            cookies,
            client_id: format!("cid-{dsid}"),
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn staged_file_commit_is_linearizable_with_logout_and_cleans_up_on_abort()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(InMemorySessionStore::new());
        let session = SessionHandle::new(Region::Global, Arc::new(NoopSessionClient), store)?;
        session.establish(synth_seed("1001")?)?;
        let binding = session.active_binding().ok_or("expected binding")?;

        let lifecycle = Arc::new(Mutex::new(FacadeLifecycleState::new(16)));
        let binding_cancel = lifecycle
            .lock()
            .map_err(|_| "lock")?
            .install_binding(binding.clone())
            .map_err(|_| "install")?;

        let dir =
            std::env::temp_dir().join(format!("icloud-photos-facade-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let temp_path = dir.join("staged-linear.tmp");
        let final_path = dir.join("staged-linear.jpg");
        let _ = fs::remove_file(&temp_path);
        let _ = fs::remove_file(&final_path);

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);

        let mut sink = FacadeMediaSink::new(
            BoundedMediaDestination::StagedFile {
                temp_path: temp_path.clone(),
                final_path: final_path.clone(),
            },
            session.clone(),
            Arc::clone(&lifecycle),
            binding.clone(),
            CancellationToken::new(),
            binding_cancel.clone(),
            AbortRecorder::new(),
        )?;
        sink.write_chunk(b"\xFF\xD8\xFF\xE0SYNTH-FILE")?;
        assert!(temp_path.exists());
        assert!(!final_path.exists());

        sink.test_under_permit_hook = Some(Box::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        }));

        let commit_task = tokio::task::spawn_blocking(move || sink.commit());
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(2)))
            .await??;

        let s_logout = session.clone();
        let mut logout_task =
            tokio::spawn(async move { s_logout.logout(CancellationToken::new()).await });

        // Logout MUST wait until PublishPermit drops.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut logout_task)
                .await
                .is_err(),
            "logout must not complete while FacadeMediaSink holds PublishPermit"
        );

        let _ = release_tx.send(());
        let published = commit_task.await??;
        assert_eq!(
            published,
            PublishedMedia::File {
                path: final_path.clone()
            }
        );
        assert!(final_path.exists());
        assert!(!temp_path.exists());
        logout_task.await??;

        // Staging cleanup after logout: new commit with stale binding removes temp_path and
        // never creates final_path2.
        let temp2 = dir.join("staged-stale.tmp");
        let final2 = dir.join("staged-stale.jpg");
        let _ = fs::remove_file(&temp2);
        let _ = fs::remove_file(&final2);
        let sink2 = FacadeMediaSink::new(
            BoundedMediaDestination::StagedFile {
                temp_path: temp2.clone(),
                final_path: final2.clone(),
            },
            session,
            lifecycle,
            binding,
            CancellationToken::new(),
            binding_cancel,
            AbortRecorder::new(),
        )?;
        assert!(temp2.exists());
        assert_eq!(sink2.commit(), Err(MediaSinkError));
        assert!(
            !temp2.exists(),
            "temp_path must be cleaned up on stale commit"
        );
        assert!(
            !final2.exists(),
            "final_path must never be created on stale commit"
        );

        let _ = fs::remove_file(&final_path);
        let _ = fs::remove_dir(&dir);
        let _ = ErrClient;
        Ok(())
    }
}
