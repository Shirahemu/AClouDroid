//! Lifecycle-bound [`PhotosTransport`] and atomic [`MediaSink`] guards.
//!
//! Security & lifecycle invariants:
//! - Authenticated CloudKit Photos JSON calls execute **exclusively** through
//!   [`SessionHandle::execute_account_request`] with a mandatory [`SessionBinding`]
//!   (`dsid` + `generation`). Never exports raw cookies, never uses [`icloud_photos::SessionCookieSet`]
//!   as a production credential provider, and never expands `icloud-transport` metadata.
//! - Signed CDN media transfers execute strictly in [`RequestScope::CookieFree`] with
//!   `ResponseEncodingPolicy::IdentityOnly` and zero session credentials.
//! - Active session binding `(dsid, generation)` and cancellation are checked at operation
//!   start, before yielding every media chunk, before returning any JSON/CDN response, and
//!   immediately before [`MediaSink::commit`]. Any logout, revocation, or account switch
//!   cancels in-flight work and guarantees stale results cannot commit.

use std::fmt;
use std::sync::{Arc, Mutex};

use icloud_photos::{
    ApiRequest, ApiResponse, BoxFuture, MediaChunkStream, MediaRequest, MediaSink, MediaSinkError,
    MediaStreamResponse, PhotosError, PhotosTransport, TransportMediaStream,
    validate_read_only_photos_api_url,
};
use icloud_policy::{RequestScope, Violation};
use icloud_session::{
    SessionBinding, SessionError, SessionHandle, SessionHttpClient, SessionStateKind, SessionStore,
};
use icloud_transport::{
    CancellationToken, Method, Request, RequestBody, SafeHeaderName, Transport,
};
use icloud_types::Region;

use crate::error::FacadeError;
use crate::registry::MediaHandleRegistry;

/// Shared lifecycle state owned by [`crate::AccountPhotosFacade`] and observed by
/// [`SessionBoundPhotosTransport`] and [`BindingCheckedMediaSink`].
///
/// Never locked across `.await` points.
pub(crate) struct FacadeLifecycleState {
    pub(crate) active_binding: Option<SessionBinding>,
    pub(crate) client_id: Option<String>,
    pub(crate) binding_cancel: CancellationToken,
    pub(crate) media_handles: MediaHandleRegistry,
}

impl FacadeLifecycleState {
    pub(crate) fn new(max_media_handles: usize) -> Self {
        Self {
            active_binding: None,
            client_id: None,
            binding_cancel: CancellationToken::new(),
            media_handles: MediaHandleRegistry::new(max_media_handles),
        }
    }

    /// Cancels all in-flight work bound to the current generation and clears cached handles.
    pub(crate) fn invalidate_current(&mut self) {
        self.binding_cancel.cancel();
        self.binding_cancel = CancellationToken::new();
        self.active_binding = None;
        self.client_id = None;
        self.media_handles.clear();
    }

    /// Installs a newly active `(dsid, generation)` binding, cancelling any prior binding first.
    pub(crate) fn activate(
        &mut self,
        binding: SessionBinding,
        client_id: String,
    ) -> CancellationToken {
        self.binding_cancel.cancel();
        let next_cancel = CancellationToken::new();
        self.binding_cancel = next_cancel.clone();
        self.active_binding = Some(binding);
        self.client_id = Some(client_id);
        self.media_handles.clear();
        next_cancel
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

/// Lifecycle-bound [`PhotosTransport`] bridging [`SessionHandle::execute_account_request`]
/// (authenticated regional JSON API calls) and [`MediaHttpClient`] (`CookieFree` CDN media).
///
/// Never uses `SessionCookieSet`, never touches raw cookies, and never expands transport metadata.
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
                if matches!(other, SessionError::Storage(_))
                    && let Ok(mut guard) = self.lifecycle.lock()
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

            // 3. Execute exclusively via lifecycle-bound SessionHandle::execute_account_request
            //    with mandatory DSID + generation binding.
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
                res = self.session.execute_account_request(
                    &self.binding,
                    Method::Post,
                    &raw_url,
                    RequestBody::json(req.body),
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

            // 5. Enforce Photos API bounded response limit without expanding transport metadata.
            if (response.body.len() as u64) > max_response_bytes {
                return Err(PhotosError::Transport(
                    icloud_transport::TransportError::ResponseTooLarge,
                ));
            }

            // 6. Re-verify binding & cancellation BEFORE publishing JSON response.
            self.check_binding_and_cancel(&req.cancel)?;

            // Transport metadata is intentionally not expanded without coordinator approval:
            // SessionHttpResponse provides status, final_scope, set_cookies (handled inside
            // SessionHandle), and bounded body.
            Ok(ApiResponse {
                status: response.status,
                final_scope: response.final_scope,
                content_type: None,
                retry_after_secs: None,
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
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<bytes::Bytes>, PhotosError>> {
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

/// Atomic [`MediaSink`] wrapper that re-verifies the active `(dsid, generation)` binding and
/// cancellation before every `write_chunk` and immediately before `commit()`.
///
/// If logout, revocation, or account switch occurs before `commit()`, this wrapper aborts
/// the inner sink and returns `Err(MediaSinkError)` while recording the exact
/// [`LifecycleAbortReason`] so stale downloads can **never** commit.
pub(crate) struct BindingCheckedMediaSink<S, C, St> {
    inner: S,
    session: SessionHandle<C, St>,
    lifecycle: Arc<Mutex<FacadeLifecycleState>>,
    binding: SessionBinding,
    caller_cancel: CancellationToken,
    binding_cancel: CancellationToken,
    abort_recorder: AbortRecorder,
}

impl<S, C, St> BindingCheckedMediaSink<S, C, St> {
    pub(crate) fn new(
        inner: S,
        session: SessionHandle<C, St>,
        lifecycle: Arc<Mutex<FacadeLifecycleState>>,
        binding: SessionBinding,
        caller_cancel: CancellationToken,
        binding_cancel: CancellationToken,
        abort_recorder: AbortRecorder,
    ) -> Self {
        Self {
            inner,
            session,
            lifecycle,
            binding,
            caller_cancel,
            binding_cancel,
            abort_recorder,
        }
    }
}

impl<S, C, St> MediaSink for BindingCheckedMediaSink<S, C, St>
where
    S: MediaSink,
    C: SessionHttpClient,
    St: SessionStore,
{
    type Output = S::Output;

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
        self.inner.write_chunk(chunk)
    }

    fn commit(self) -> Result<Self::Output, MediaSinkError> {
        enum CommitFailure {
            Invalidated,
            SinkFailed,
        }

        let mut inner = Some(self.inner);
        let result = self.session.try_commit_bound(
            &self.binding,
            &self.caller_cancel,
            || -> Result<Self::Output, CommitFailure> {
                if self.binding_cancel.is_cancelled() {
                    return Err(CommitFailure::Invalidated);
                }
                let lifecycle_matches = self
                    .lifecycle
                    .lock()
                    .ok()
                    .is_some_and(|guard| guard.active_binding.as_ref() == Some(&self.binding));
                if !lifecycle_matches {
                    return Err(CommitFailure::Invalidated);
                }
                match inner.take() {
                    Some(sink) => sink.commit().map_err(|_| CommitFailure::SinkFailed),
                    None => Err(CommitFailure::SinkFailed),
                }
            },
        );

        match result {
            Ok(Ok(output)) => Ok(output),
            Ok(Err(CommitFailure::SinkFailed)) => {
                if let Some(sink) = inner.take() {
                    sink.abort();
                }
                Err(MediaSinkError)
            }
            Ok(Err(CommitFailure::Invalidated)) => {
                self.abort_recorder
                    .record(LifecycleAbortReason::SessionInvalidated);
                if let Some(sink) = inner.take() {
                    sink.abort();
                }
                Err(MediaSinkError)
            }
            Err(session_err) => {
                let reason = match session_err {
                    SessionError::Cancelled => LifecycleAbortReason::Cancelled,
                    SessionError::SessionExpired => LifecycleAbortReason::SessionExpired,
                    SessionError::CleanupPending => LifecycleAbortReason::CleanupPending,
                    SessionError::NotAuthenticated
                    | SessionError::SessionInvalidated
                    | SessionError::AccountMismatch => LifecycleAbortReason::SessionInvalidated,
                    other => LifecycleAbortReason::Session(other),
                };
                if !matches!(session_err, SessionError::Cancelled)
                    && let Ok(mut guard) = self.lifecycle.lock()
                {
                    guard.invalidate_if_matching(&self.binding);
                }
                self.abort_recorder.record(reason);
                if let Some(sink) = inner.take() {
                    sink.abort();
                }
                Err(MediaSinkError)
            }
        }
    }

    fn abort(self) {
        self.inner.abort();
    }
}
