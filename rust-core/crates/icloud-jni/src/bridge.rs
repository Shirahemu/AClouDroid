//! Core owned bridge registry, lifecycle workers, bounded queues, handle validation,
//! secret zeroization, and commit-point cancellation semantics.
//!
//! This module is 100% safe Rust (`#[forbid(unsafe_code)]` applied from `lib.rs`) and is
//! exercised directly by both the JNI C-ABI layer (`jni_abi.rs`) and synthetic integration tests.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use icloud_auth::AuthHttpClient;
use icloud_photos_facade::{
    AccountPhotosFacade, AlbumAssetsRequest, AuthAttemptId, CancellationToken, ChangesRequest,
    CountsRequest, DEFAULT_MAX_MEDIA_HANDLES, FacadeAlbum, FacadeAlbumAssetsPage, FacadeError,
    FacadeLimits, FacadePhotoChangesPage, FacadePhotoPage, FacadeRefreshUrlsResult,
    FacadeSecondFactorChallenge, FacadeSessionStatus, LibraryCounts, LibraryPageRequest,
    MAX_CONFIGURABLE_MEDIA_HANDLES, MediaHttpClient, PaginationLimits, RecentlyDeletedIds,
    RecentlyDeletedPageRequest, RefreshUrlsRequest, Region, SecretPassword, SessionStateKind,
    SessionStore, SignInOutcome, SmartAlbumPageRequest, VerificationMethod, ZoneStatus,
};
use icloud_session::SessionHttpClient;
use icloud_transport::{Transport, TransportConfig};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::error::{BridgeErrorCode, BridgeErrorDto, RecoveryReasonDto};
use crate::handles::{AuthAttemptTable, MediaHandleTable, OperationTable, ensure_not_reentrant};
use crate::protocol::{
    AbiHandshakeRequestDto, AbiHandshakeResponseDto, AlbumAssetsRequestDto, AlbumsListDto,
    BeginSignInRequestDto, ChangesRequestDto, CountsRequestDto, CreateBridgeRequestDto,
    CreateBridgeResponseDto, DEFAULT_MAX_CONCURRENT_OPS, DTO_SCHEMA_VERSION,
    DownloadMediaRequestDto, FetchAlbumsRequestDto, JNI_ABI_MAJOR, JNI_ABI_MINOR, LibraryCountsDto,
    LibraryPageRequestDto, MAX_ACTIVE_BRIDGES, MAX_APPLE_ID_BYTES, MAX_CONFIGURABLE_CONCURRENT_OPS,
    MAX_DTO_JSON_BYTES, MAX_PASSWORD_BYTES, MAX_SECRET_BYTES, MAX_VERIFICATION_CODE_BYTES,
    RecentlyDeletedIdsDto, RecentlyDeletedIdsRequestDto, RecentlyDeletedPageRequestDto,
    RefreshUrlsRequestDto, RequestSmsCodeRequestDto, SecondFactorChallengeDto, SessionStatusDto,
    SignInOutcomeDto, SmartAlbumPageRequestDto, UnitResponseDto, VerifySecondFactorRequestDto,
    ZoneStatusDto, decode_request_json, encode_error_envelope, encode_success_envelope,
    project_album_assets_page_dto, project_changes_page_dto, project_photo_page_dto,
    project_refresh_urls_dto,
};
use crate::scoped::{
    ScopedCreate, ScopedOperation, ScopedRead, ScopedService, ServiceScope, decode_scoped,
    valid_long,
};
use crate::store_worker::{StoreBackend, StoreWorkerHandle, StoreWorkerProxy, StoreWriteMode};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Object-safe bridge over [`AccountPhotosFacade`] so production (`Transport`) and synthetic
/// tests (`ScriptedAuth`/`ScriptedSession`/`ScriptedMedia`) share the exact same `BridgeInstance`.
trait FacadeOps: Send + Sync {
    fn status(&self) -> FacadeSessionStatus;
    #[cfg(feature = "stage3-fixture")]
    fn scoped_service<'a>(
        &'a self,
        operation: ScopedOperation,
        generation: u64,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<serde_json::Value, BridgeErrorDto>>;
    fn cancel_sign_in(&self);
    fn retry_cleanup(&self) -> Result<FacadeSessionStatus, FacadeError>;

    fn begin_sign_in<'a>(
        &'a self,
        apple_id: &'a str,
        password: SecretPassword,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<SignInOutcome, FacadeError>>;

    fn request_sms_code<'a>(
        &'a self,
        attempt_id: AuthAttemptId,
        phone_id: u32,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadeSecondFactorChallenge, FacadeError>>;

    fn verify_second_factor<'a>(
        &'a self,
        attempt_id: AuthAttemptId,
        code: &'a str,
        method: VerificationMethod,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<SignInOutcome, FacadeError>>;

    fn refresh_session<'a>(
        &'a self,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadeSessionStatus, FacadeError>>;

    fn logout<'a>(&'a self, cancel: CancellationToken) -> BoxFuture<'a, Result<(), FacadeError>>;

    fn check_primary_zone<'a>(
        &'a self,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<ZoneStatus, FacadeError>>;

    fn fetch_library_page<'a>(
        &'a self,
        req: LibraryPageRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadePhotoPage, FacadeError>>;

    fn fetch_changes<'a>(
        &'a self,
        req: ChangesRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadePhotoChangesPage, FacadeError>>;

    fn refresh_asset_urls<'a>(
        &'a self,
        req: RefreshUrlsRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadeRefreshUrlsResult, FacadeError>>;

    fn fetch_recently_deleted_page<'a>(
        &'a self,
        req: RecentlyDeletedPageRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadePhotoPage, FacadeError>>;

    fn fetch_recently_deleted_ids<'a>(
        &'a self,
        start_marker: Option<String>,
        pagination: Option<PaginationLimits>,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<RecentlyDeletedIds, FacadeError>>;

    fn fetch_albums<'a>(
        &'a self,
        pagination: Option<PaginationLimits>,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<FacadeAlbum>, FacadeError>>;

    fn fetch_album_assets<'a>(
        &'a self,
        req: AlbumAssetsRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadeAlbumAssetsPage, FacadeError>>;

    fn fetch_smart_album_page<'a>(
        &'a self,
        req: SmartAlbumPageRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadePhotoPage, FacadeError>>;

    fn fetch_counts<'a>(
        &'a self,
        req: CountsRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<LibraryCounts, FacadeError>>;
}

impl<A, C, M, St> FacadeOps for AccountPhotosFacade<A, C, M, St>
where
    A: AuthHttpClient + 'static,
    C: SessionHttpClient + 'static,
    M: MediaHttpClient + 'static,
    St: SessionStore + 'static,
{
    #[cfg(feature = "stage3-fixture")]
    fn scoped_service<'a>(
        &'a self,
        operation: ScopedOperation,
        generation: u64,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<serde_json::Value, BridgeErrorDto>> {
        Box::pin(async move {
            crate::service_dispatch::read(self.service_session(), operation, generation, cancel)
                .await
        })
    }

    fn status(&self) -> FacadeSessionStatus {
        AccountPhotosFacade::status(self)
    }

    fn cancel_sign_in(&self) {
        AccountPhotosFacade::cancel_sign_in(self);
    }

    fn retry_cleanup(&self) -> Result<FacadeSessionStatus, FacadeError> {
        AccountPhotosFacade::retry_cleanup(self)
    }

    fn begin_sign_in<'a>(
        &'a self,
        apple_id: &'a str,
        password: SecretPassword,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<SignInOutcome, FacadeError>> {
        Box::pin(AccountPhotosFacade::begin_sign_in(
            self, apple_id, password, cancel,
        ))
    }

    fn request_sms_code<'a>(
        &'a self,
        attempt_id: AuthAttemptId,
        phone_id: u32,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadeSecondFactorChallenge, FacadeError>> {
        Box::pin(AccountPhotosFacade::request_sms_code(
            self, attempt_id, phone_id, cancel,
        ))
    }

    fn verify_second_factor<'a>(
        &'a self,
        attempt_id: AuthAttemptId,
        code: &'a str,
        method: VerificationMethod,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<SignInOutcome, FacadeError>> {
        Box::pin(AccountPhotosFacade::verify_second_factor(
            self, attempt_id, code, method, cancel,
        ))
    }

    fn refresh_session<'a>(
        &'a self,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadeSessionStatus, FacadeError>> {
        Box::pin(AccountPhotosFacade::refresh_session(self, cancel))
    }

    fn logout<'a>(&'a self, cancel: CancellationToken) -> BoxFuture<'a, Result<(), FacadeError>> {
        Box::pin(AccountPhotosFacade::logout(self, cancel))
    }

    fn check_primary_zone<'a>(
        &'a self,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<ZoneStatus, FacadeError>> {
        Box::pin(AccountPhotosFacade::check_primary_zone(self, cancel))
    }

    fn fetch_library_page<'a>(
        &'a self,
        req: LibraryPageRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadePhotoPage, FacadeError>> {
        Box::pin(AccountPhotosFacade::fetch_library_page(self, req, cancel))
    }

    fn fetch_changes<'a>(
        &'a self,
        req: ChangesRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadePhotoChangesPage, FacadeError>> {
        Box::pin(AccountPhotosFacade::fetch_changes(self, req, cancel))
    }

    fn refresh_asset_urls<'a>(
        &'a self,
        req: RefreshUrlsRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadeRefreshUrlsResult, FacadeError>> {
        Box::pin(AccountPhotosFacade::refresh_asset_urls(self, req, cancel))
    }

    fn fetch_recently_deleted_page<'a>(
        &'a self,
        req: RecentlyDeletedPageRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadePhotoPage, FacadeError>> {
        Box::pin(AccountPhotosFacade::fetch_recently_deleted_page(
            self, req, cancel,
        ))
    }

    fn fetch_recently_deleted_ids<'a>(
        &'a self,
        start_marker: Option<String>,
        pagination: Option<PaginationLimits>,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<RecentlyDeletedIds, FacadeError>> {
        Box::pin(AccountPhotosFacade::fetch_recently_deleted_ids(
            self,
            start_marker,
            pagination,
            cancel,
        ))
    }

    fn fetch_albums<'a>(
        &'a self,
        pagination: Option<PaginationLimits>,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<FacadeAlbum>, FacadeError>> {
        Box::pin(AccountPhotosFacade::fetch_albums(self, pagination, cancel))
    }

    fn fetch_album_assets<'a>(
        &'a self,
        req: AlbumAssetsRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadeAlbumAssetsPage, FacadeError>> {
        Box::pin(AccountPhotosFacade::fetch_album_assets(self, req, cancel))
    }

    fn fetch_smart_album_page<'a>(
        &'a self,
        req: SmartAlbumPageRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<FacadePhotoPage, FacadeError>> {
        Box::pin(AccountPhotosFacade::fetch_smart_album_page(
            self, req, cancel,
        ))
    }

    fn fetch_counts<'a>(
        &'a self,
        req: CountsRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<LibraryCounts, FacadeError>> {
        Box::pin(AccountPhotosFacade::fetch_counts(self, req, cancel))
    }
}

const STATE_OPEN: u8 = 0;
const STATE_CLOSING: u8 = 1;
const STATE_QUARANTINED: u8 = 2;
const STATE_CLOSED: u8 = 3;

/// Default unified bounded deadline for `close_bridge` (covering in-flight drain, store worker,
/// and Tokio runtime shutdown).
pub const DEFAULT_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

struct BridgeRegistration {
    scope: ServiceScope,
    fixture: bool,
    max_concurrent_ops: usize,
    max_media_handles: usize,
}

/// Owned per-bridge runtime, facade, handle tables, and blocking store worker.
pub struct BridgeInstance {
    owner_id: u64,
    scope: ServiceScope,
    fixture: bool,
    lifecycle: AtomicU8,
    active_calls_lock: Mutex<usize>,
    active_calls_cvar: Condvar,
    facade: Arc<dyn FacadeOps>,
    runtime: Mutex<Option<Runtime>>,
    op_semaphore: Arc<Semaphore>,
    ops: Mutex<OperationTable>,
    auth_attempts: Mutex<AuthAttemptTable>,
    media_handles: Mutex<MediaHandleTable>,
    scoped_cursors: Mutex<crate::scoped::ScopedCursors>,
    store_worker: StoreWorkerHandle,
    store_proxy: StoreWorkerProxy,
}

struct ActiveCallGuard<'a> {
    instance: &'a BridgeInstance,
}

impl Drop for ActiveCallGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut count) = self.instance.active_calls_lock.lock() {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.instance.active_calls_cvar.notify_all();
            }
        }
    }
}

struct OpRegistrationGuard<'a> {
    instance: &'a BridgeInstance,
    op_id: u64,
    _call_guard: ActiveCallGuard<'a>,
}

impl Drop for OpRegistrationGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.instance.ops.lock() {
            guard.remove(self.op_id);
        }
    }
}

impl BridgeInstance {
    fn new(
        owner_id: u64,
        config: BridgeRegistration,
        facade: Arc<dyn FacadeOps>,
        store_worker: StoreWorkerHandle,
        store_proxy: StoreWorkerProxy,
    ) -> Result<Self, BridgeErrorDto> {
        let runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .thread_name("icloud-jni-rt")
            .enable_all()
            .build()
            .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::Unknown))?;

        Ok(Self {
            owner_id,
            scope: config.scope,
            fixture: config.fixture,
            lifecycle: AtomicU8::new(STATE_OPEN),
            active_calls_lock: Mutex::new(0),
            active_calls_cvar: Condvar::new(),
            facade,
            runtime: Mutex::new(Some(runtime)),
            op_semaphore: Arc::new(Semaphore::new(config.max_concurrent_ops)),
            ops: Mutex::new(OperationTable::new()),
            auth_attempts: Mutex::new(AuthAttemptTable::new(owner_id)),
            media_handles: Mutex::new(MediaHandleTable::new(owner_id, config.max_media_handles)),
            scoped_cursors: Mutex::new(crate::scoped::ScopedCursors::new()),
            store_worker,
            store_proxy,
        })
    }

    fn check_open(&self) -> Result<(), BridgeErrorDto> {
        if self.lifecycle.load(Ordering::Acquire) != STATE_OPEN {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::HandleClosed));
        }
        Ok(())
    }

    fn enter_call(&self) -> Result<ActiveCallGuard<'_>, BridgeErrorDto> {
        let mut count = self
            .active_calls_lock
            .lock()
            .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::HandleClosed))?;
        if self.lifecycle.load(Ordering::Acquire) != STATE_OPEN {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::HandleClosed));
        }
        *count = count.saturating_add(1);
        Ok(ActiveCallGuard { instance: self })
    }

    fn begin_op(
        &self,
        op_id: u64,
    ) -> Result<
        (
            tokio::sync::OwnedSemaphorePermit,
            CancellationToken,
            OpRegistrationGuard<'_>,
        ),
        BridgeErrorDto,
    > {
        let call_guard = self.enter_call()?;
        let permit = self
            .op_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::QueueFull))?;
        let token = {
            let mut ops = self
                .ops
                .lock()
                .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::HandleClosed))?;
            ops.register(op_id)?
        };
        let guard = OpRegistrationGuard {
            instance: self,
            op_id,
            _call_guard: call_guard,
        };
        Ok((permit, token, guard))
    }

    fn block_on<F, T>(&self, fut: F) -> Result<T, BridgeErrorDto>
    where
        F: Future<Output = T>,
    {
        // Clone runtime handle without holding the mutex across the blocking wait.
        let handle = {
            let guard = self
                .runtime
                .lock()
                .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::HandleClosed))?;
            let Some(rt) = guard.as_ref() else {
                return Err(BridgeErrorDto::simple(BridgeErrorCode::HandleClosed));
            };
            rt.handle().clone()
        };
        Ok(handle.block_on(fut))
    }

    /// Non-blocking invalidation followed by a single unified bounded deadline covering:
    /// in-flight call drain (avoiding deadlock on `session_transition_lock`), `StoreWorker`
    /// drain/join, `facade.cancel_sign_in()`, and Tokio runtime shutdown.
    ///
    /// Returns `Ok(())` ONLY when fully drained and closed (`STATE_CLOSED`).
    /// On timeout, transitions to `STATE_QUARANTINED` (retryable) and returns `Err(Timeout)`
    /// without releasing the owner handle.
    pub fn close_bounded(&self, timeout: Duration) -> Result<(), BridgeErrorDto> {
        let deadline = Instant::now() + timeout;

        {
            let _lock = self
                .active_calls_lock
                .lock()
                .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::Unknown))?;
            match self.lifecycle.load(Ordering::Acquire) {
                STATE_CLOSED => return Ok(()),
                STATE_CLOSING => return Err(BridgeErrorDto::simple(BridgeErrorCode::Conflict)),
                STATE_OPEN | STATE_QUARANTINED => {
                    self.lifecycle.store(STATE_CLOSING, Ordering::Release);
                }
                _ => return Err(BridgeErrorDto::simple(BridgeErrorCode::Unknown)),
            }
        }

        // Phase 1: Strictly non-blocking invalidation (NEVER acquires `session_transition_lock`).
        if let Ok(mut ops) = self.ops.lock() {
            ops.close_and_cancel_all();
        }
        if let Ok(mut attempts) = self.auth_attempts.lock() {
            attempts.clear();
        }
        if let Ok(mut handles) = self.media_handles.lock() {
            handles.clear();
        }
        if let Ok(mut cursors) = self.scoped_cursors.lock() {
            cursors.clear();
        }
        self.store_worker.begin_shutdown();

        // Phase 2: Wait for all in-flight calls to drain within the shared deadline.
        let calls_drained = match self.active_calls_lock.lock() {
            Ok(mut count) => {
                let mut current = *count;
                while current > 0 {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    match self.active_calls_cvar.wait_timeout(count, remaining) {
                        Ok((guard, _)) => {
                            count = guard;
                            current = *count;
                        }
                        Err(_) => {
                            current = 1;
                            break;
                        }
                    }
                }
                current == 0
            }
            Err(_) => false,
        };

        if !calls_drained {
            self.store_worker.quarantine();
            self.lifecycle.store(STATE_QUARANTINED, Ordering::Release);
            return Err(BridgeErrorDto::simple(BridgeErrorCode::Timeout));
        }

        // Phase 3: Drain & join StoreWorker within the remaining shared deadline.
        if !self.store_worker.wait_shutdown_until(deadline) {
            self.lifecycle.store(STATE_QUARANTINED, Ordering::Release);
            return Err(BridgeErrorDto::simple(BridgeErrorCode::Timeout));
        }

        // Phase 4: Safe now (zero in-flight calls hold `session_transition_lock`).
        self.facade.cancel_sign_in();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Ok(mut rt_guard) = self.runtime.lock() {
            if let Some(rt) = rt_guard.take() {
                rt.shutdown_timeout(remaining);
            }
        }
        self.lifecycle.store(STATE_CLOSED, Ordering::Release);
        Ok(())
    }

    pub fn close_idempotent(&self) {
        let _ = self.close_bounded(DEFAULT_CLOSE_TIMEOUT);
    }

    fn cancel_op(&self, op_id: u64) -> Result<bool, BridgeErrorDto> {
        let mut ops = self
            .ops
            .lock()
            .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::HandleClosed))?;
        ops.cancel(op_id)
    }

    fn status_dto(&self) -> SessionStatusDto {
        SessionStatusDto::from_facade(self.owner_id, self.facade.status())
    }
}

impl Drop for BridgeInstance {
    fn drop(&mut self) {
        self.close_idempotent();
    }
}

struct RegistryState {
    next_owner_id: u64,
    instances: HashMap<u64, Arc<BridgeInstance>>,
}

/// Process-local bounded table of independently owned [`BridgeInstance`]s.
///
/// Never holds a global mutable session pointer; each bridge is created, addressed, and
/// closed explicitly by its unique monotonic `owner_id`.
pub struct BridgeRegistry {
    state: Mutex<RegistryState>,
}

impl BridgeRegistry {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(RegistryState {
                next_owner_id: 1,
                instances: HashMap::new(),
            }),
        }
    }

    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<BridgeRegistry> = OnceLock::new();
        GLOBAL.get_or_init(Self::new)
    }

    /// ABI handshake validating major/minor ABI and DTO schema version.
    pub fn handshake(&self, req_json: &[u8]) -> Vec<u8> {
        if let Err(err) = ensure_not_reentrant() {
            return encode_error_envelope(err);
        }
        let req: AbiHandshakeRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let compatible = is_abi_compatible(
            req.expected_abi_major,
            req.expected_abi_minor,
            req.expected_dto_schema_version,
            JNI_ABI_MAJOR,
            JNI_ABI_MINOR,
            DTO_SCHEMA_VERSION,
        );
        let resp = AbiHandshakeResponseDto {
            abi_major: JNI_ABI_MAJOR,
            abi_minor: JNI_ABI_MINOR,
            dto_schema_version: DTO_SCHEMA_VERSION,
            max_dto_bytes: MAX_DTO_JSON_BYTES,
            max_secret_bytes: MAX_SECRET_BYTES,
            max_concurrent_ops: DEFAULT_MAX_CONCURRENT_OPS,
            compatible,
        };
        if !compatible {
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::AbiMismatch));
        }
        encode_success_envelope(resp, false, false)
    }

    /// Creates a production bridge wired to `icloud_transport::Transport` and the provided
    /// platform `StoreBackend` running on a dedicated blocking worker thread.
    pub fn create_production_bridge<B: StoreBackend>(
        &self,
        req_json: &[u8],
        store_backend: B,
    ) -> Vec<u8> {
        if let Err(err) = ensure_not_reentrant() {
            return encode_error_envelope(err);
        }
        // V2 uses a distinct exact schema; never downgrade malformed requests into an accepted V1.
        if let Ok(scoped) = decode_scoped::<ScopedCreate>(req_json) {
            return self.create_scoped_fixture(scoped, store_backend);
        }
        let req: CreateBridgeRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (max_concurrent_ops, limits) = match parse_create_config(&req) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };

        let region = Region::from(req.region);
        let transport = match Transport::new(TransportConfig::default()) {
            Ok(t) => Arc::new(t),
            Err(err) => {
                return encode_error_envelope(BridgeErrorDto::from_facade_error(err.into()));
            }
        };
        let (store_worker, store_proxy) = match StoreWorkerHandle::spawn(store_backend) {
            Ok(pair) => pair,
            Err(_) => {
                return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Unknown));
            }
        };
        let facade = match AccountPhotosFacade::new_with_transport(
            region,
            transport,
            Arc::new(store_proxy.clone()),
            limits,
        ) {
            Ok(f) => Arc::new(f),
            Err(err) => {
                store_worker.shutdown();
                return encode_error_envelope(BridgeErrorDto::from_facade_error(err));
            }
        };

        self.register_instance(
            BridgeRegistration {
                scope: ServiceScope::photos_legacy(region.into()),
                fixture: false,
                max_concurrent_ops,
                max_media_handles: limits.max_media_handles,
            },
            facade,
            store_worker,
            store_proxy,
        )
    }

    /// Creates a bridge wired to caller-supplied `AccountPhotosFacade` parts (for synthetic tests).
    pub fn create_bridge_with_facade<A, C, M, B>(
        &self,
        req_json: &[u8],
        store_backend: B,
        build_facade: impl FnOnce(
            Region,
            Arc<StoreWorkerProxy>,
            FacadeLimits,
        )
            -> Result<AccountPhotosFacade<A, C, M, StoreWorkerProxy>, FacadeError>,
    ) -> Vec<u8>
    where
        A: AuthHttpClient + 'static,
        C: SessionHttpClient + 'static,
        M: MediaHttpClient + 'static,
        B: StoreBackend,
    {
        if let Err(err) = ensure_not_reentrant() {
            return encode_error_envelope(err);
        }
        let req: CreateBridgeRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (max_concurrent_ops, limits) = match parse_create_config(&req) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };

        let region = Region::from(req.region);
        let (store_worker, store_proxy) = match StoreWorkerHandle::spawn(store_backend) {
            Ok(pair) => pair,
            Err(_) => {
                return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Unknown));
            }
        };
        let facade = match build_facade(region, Arc::new(store_proxy.clone()), limits) {
            Ok(f) => Arc::new(f),
            Err(err) => {
                store_worker.shutdown();
                return encode_error_envelope(BridgeErrorDto::from_facade_error(err));
            }
        };

        self.register_instance(
            BridgeRegistration {
                scope: ServiceScope::photos_legacy(region.into()),
                fixture: false,
                max_concurrent_ops,
                max_media_handles: limits.max_media_handles,
            },
            facade,
            store_worker,
            store_proxy,
        )
    }

    fn create_scoped_fixture<B: StoreBackend>(&self, request: ScopedCreate, backend: B) -> Vec<u8> {
        let scope = match ServiceScope::new(&request) {
            Ok(scope) => scope,
            Err(err) => return encode_error_envelope(err),
        };
        if scope.live() || scope.region() != crate::protocol::RegionDto::Global {
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
        }
        #[cfg(not(feature = "stage3-fixture"))]
        {
            let _ = (scope, backend);
            encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation))
        }
        #[cfg(feature = "stage3-fixture")]
        {
            let req = CreateBridgeRequestDto {
                schema_version: DTO_SCHEMA_VERSION,
                region: request.region,
                max_concurrent_ops: request.max_concurrent_ops,
                max_media_handles: request.max_media_handles,
            };
            let (max_ops, limits) = match parse_create_config(&req) {
                Ok(v) => v,
                Err(err) => return encode_error_envelope(err),
            };
            let (store_worker, store_proxy) = match StoreWorkerHandle::spawn(backend) {
                Ok(pair) => pair,
                Err(_) => {
                    return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Unknown));
                }
            };
            let facade =
                match crate::fixture::build(scope.service(), Arc::new(store_proxy.clone()), limits)
                {
                    Ok(f) => Arc::new(f),
                    Err(e) => {
                        store_worker.shutdown();
                        return encode_error_envelope(BridgeErrorDto::from_facade_error(e));
                    }
                };
            self.register_instance(
                BridgeRegistration {
                    scope,
                    fixture: true,
                    max_concurrent_ops: max_ops,
                    max_media_handles: limits.max_media_handles,
                },
                facade,
                store_worker,
                store_proxy,
            )
        }
    }

    pub fn begin_fixture(&self, owner_id: u64, op_id: u64, request: &[u8]) -> Vec<u8> {
        if !self.get_open(owner_id).is_ok_and(|o| o.fixture) {
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
        }
        #[cfg(feature = "stage3-fixture")]
        return self.begin_sign_in(
            owner_id,
            op_id,
            request,
            b"stage3-fixture@example.invalid",
            b"isolated synthetic input",
        );
        #[cfg(not(feature = "stage3-fixture"))]
        {
            let _ = (op_id, request);
            encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation))
        }
    }

    pub fn verify_fixture(&self, owner_id: u64, op_id: u64, request: &[u8]) -> Vec<u8> {
        if !self.get_open(owner_id).is_ok_and(|o| o.fixture) {
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
        }
        #[cfg(feature = "stage3-fixture")]
        return self.verify_second_factor(owner_id, op_id, request, b"123456");
        #[cfg(not(feature = "stage3-fixture"))]
        {
            let _ = (op_id, request);
            encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation))
        }
    }

    /// The new scoped read export has no route to recent-deleted or media publication.
    pub fn scoped_read(&self, owner_id: u64, op_id: u64, request: &[u8]) -> Vec<u8> {
        let instance = match self.get_open(owner_id) {
            Ok(v) => v,
            Err(e) => return encode_error_envelope(e),
        };
        if !instance.fixture {
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
        }
        let req: ScopedRead = match decode_scoped(request) {
            Ok(v) => v,
            Err(e) => return encode_error_envelope(e),
        };
        let status = instance.facade.status().summary;
        if let Err(e) = instance.scope.validate_read(
            &req,
            op_id,
            status.generation,
            status.state == SessionStateKind::Active,
        ) {
            return encode_error_envelope(e);
        }
        use crate::scoped::PageContext;
        let mut pagination = None;
        let response = match req.operation {
            ScopedOperation::PhotosPrimaryZone {} => self.check_primary_zone(owner_id, op_id),
            ScopedOperation::PhotosAlbums {} => {
                self.fetch_albums(owner_id, op_id, br#"{"schemaVersion":1}"#)
            }
            operation @ (ScopedOperation::PhotosLibraryPage { .. }
            | ScopedOperation::PhotosAlbumAssets { .. }) => {
                let (context, token) = match operation {
                    ScopedOperation::PhotosLibraryPage { cursor } => (PageContext::Library, cursor),
                    ScopedOperation::PhotosAlbumAssets { album_id, cursor } => {
                        (PageContext::Album(album_id), cursor)
                    }
                    _ => {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::InvalidRequest,
                        ));
                    }
                };
                let chain = match instance.scoped_cursors.lock() {
                    Ok(mut t) => match t.consume(req.generation, &context, token) {
                        Ok(x) => x,
                        Err(e) => return encode_error_envelope(e),
                    },
                    Err(_) => {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::Unknown,
                        ));
                    }
                };
                let mut body =
                    serde_json::json!({"schemaVersion":DTO_SCHEMA_VERSION,"resultsLimit":50});
                if let Some(marker) = chain.marker.as_ref() {
                    body["continuationMarker"] = serde_json::json!(marker);
                }
                if let PageContext::Album(ref id) = context {
                    body["albumId"] = serde_json::json!(id);
                }
                let bytes = match serde_json::to_vec(&body) {
                    Ok(x) => x,
                    Err(_) => {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::Unknown,
                        ));
                    }
                };
                let res = match context {
                    PageContext::Library => self.fetch_library_page(owner_id, op_id, &bytes),
                    PageContext::Album(_) => self.fetch_album_assets(owner_id, op_id, &bytes),
                };
                pagination = Some((context, chain));
                res
            }
            other => {
                #[cfg(feature = "stage3-fixture")]
                {
                    if !instance.fixture || other.service() == ScopedService::Photos {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::PolicyViolation,
                        ));
                    }
                    let (_permit, cancel, _guard) = match instance.begin_op(op_id) {
                        Ok(v) => v,
                        Err(e) => return encode_error_envelope(e),
                    };
                    match instance.block_on(instance.facade.scoped_service(
                        other,
                        req.generation,
                        cancel.clone(),
                    )) {
                        Ok(Ok(value)) if !cancel.is_cancelled() => {
                            encode_success_envelope(value, false, false)
                        }
                        Ok(Ok(_)) => encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::Cancelled,
                        )),
                        Ok(Err(e)) | Err(e) => encode_error_envelope(e),
                    }
                }
                #[cfg(not(feature = "stage3-fixture"))]
                {
                    let _ = other;
                    encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation))
                }
            }
        };
        let after = instance.facade.status().summary;
        if instance.check_open().is_err()
            || after.generation != req.generation
            || after.state != SessionStateKind::Active
        {
            return encode_error_envelope(BridgeErrorDto::simple(
                BridgeErrorCode::SessionInvalidated,
            ));
        }
        // Remove raw synchronization/continuation tokens from scoped responses.
        if let Some((context, chain)) = pagination {
            let mut envelope: serde_json::Value = match serde_json::from_slice(&response) {
                Ok(x) => x,
                Err(_) => {
                    return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Parse));
                }
            };
            if envelope["ok"] == true {
                let Some(data) = envelope["data"].as_object_mut() else {
                    return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Parse));
                };
                data.remove("syncToken");
                let marker = data
                    .remove("continuationMarker")
                    .and_then(|v| v.as_str().map(str::to_owned));
                if let Some(marker) = marker {
                    let token = match instance.scoped_cursors.lock() {
                        Ok(mut t) => {
                            match t.issue(owner_id, req.generation, context, chain, marker) {
                                Ok(x) => x,
                                Err(e) => return encode_error_envelope(e),
                            }
                        }
                        Err(_) => {
                            return encode_error_envelope(BridgeErrorDto::simple(
                                BridgeErrorCode::Unknown,
                            ));
                        }
                    };
                    data.insert(
                        "continuationMarker".to_owned(),
                        serde_json::Value::String(token),
                    );
                }
            }
            return match serde_json::to_vec(&envelope) {
                Ok(b) if b.len() <= MAX_DTO_JSON_BYTES => b,
                _ => {
                    encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PayloadTooLarge))
                }
            };
        }
        response
    }

    fn register_instance(
        &self,
        config: BridgeRegistration,
        facade: Arc<dyn FacadeOps>,
        store_worker: StoreWorkerHandle,
        store_proxy: StoreWorkerProxy,
    ) -> Vec<u8> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                store_worker.shutdown();
                return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Unknown));
            }
        };
        if guard.instances.len() >= MAX_ACTIVE_BRIDGES {
            drop(guard);
            store_worker.shutdown();
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::QueueFull));
        }

        let owner_id = guard.next_owner_id;
        // The JVM Long boundary is signed; never saturate/reuse an already issued owner.
        if !valid_long(owner_id) {
            drop(guard);
            store_worker.shutdown();
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::QueueFull));
        }
        guard.next_owner_id += 1;
        let region = config.scope.region();
        let max_concurrent_ops = config.max_concurrent_ops;
        let instance =
            match BridgeInstance::new(owner_id, config, facade, store_worker, store_proxy) {
                Ok(inst) => Arc::new(inst),
                Err(err) => return encode_error_envelope(err),
            };
        let status = instance.status_dto();
        guard.instances.insert(owner_id, instance);

        encode_success_envelope(
            CreateBridgeResponseDto {
                owner_id,
                region,
                max_concurrent_ops,
                status,
            },
            false,
            false,
        )
    }

    fn get_open(&self, owner_id: u64) -> Result<Arc<BridgeInstance>, BridgeErrorDto> {
        ensure_not_reentrant()?;
        if !valid_long(owner_id) {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidHandle));
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::Unknown))?;
        let Some(instance) = guard.instances.get(&owner_id) else {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::HandleClosed));
        };
        instance.check_open()?;
        Ok(Arc::clone(instance))
    }

    /// Bounded, truthful, retryable close: removes `owner_id` ONLY after in-flight calls,
    /// `StoreWorker`, and Tokio runtime have fully drained. On timeout, keeps `owner_id`
    /// quarantined in the registry and returns `TIMEOUT` (`isRetryable = true`).
    pub fn close_bridge(&self, owner_id: u64) -> Vec<u8> {
        self.close_bridge_with_timeout(owner_id, DEFAULT_CLOSE_TIMEOUT)
    }

    pub fn close_bridge_with_timeout(&self, owner_id: u64, timeout: Duration) -> Vec<u8> {
        if let Err(err) = ensure_not_reentrant() {
            return encode_error_envelope(err);
        }
        if !valid_long(owner_id) {
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::InvalidHandle));
        }
        let instance = self
            .state
            .lock()
            .ok()
            .and_then(|g| g.instances.get(&owner_id).cloned());
        let Some(instance) = instance else {
            return encode_success_envelope(UnitResponseDto { done: true }, false, false);
        };
        match instance.close_bounded(timeout) {
            Ok(()) => {
                if let Ok(mut guard) = self.state.lock() {
                    guard.instances.remove(&owner_id);
                }
                encode_success_envelope(UnitResponseDto { done: true }, false, false)
            }
            Err(err) => encode_error_envelope(err),
        }
    }

    /// Signals cancellation for an in-flight or pending operation bound to `(owner_id, op_id)`.
    pub fn cancel_operation(&self, owner_id: u64, op_id: u64) -> Vec<u8> {
        if let Err(err) = ensure_not_reentrant() {
            return encode_error_envelope(err);
        }
        if !valid_long(owner_id) || !valid_long(op_id) {
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
        }
        let instance = self
            .state
            .lock()
            .ok()
            .and_then(|g| g.instances.get(&owner_id).cloned());
        let Some(instance) = instance else {
            return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::HandleClosed));
        };
        match instance.cancel_op(op_id) {
            Ok(cancelled) => {
                encode_success_envelope(UnitResponseDto { done: cancelled }, false, false)
            }
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn get_status(&self, owner_id: u64) -> Vec<u8> {
        let instance = match self.get_open(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let _call = match instance.enter_call() {
            Ok(g) => g,
            Err(err) => return encode_error_envelope(err),
        };
        encode_success_envelope(instance.status_dto(), false, false)
    }

    pub fn cancel_sign_in(&self, owner_id: u64) -> Vec<u8> {
        let instance = match self.get_open(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let _call = match instance.enter_call() {
            Ok(g) => g,
            Err(err) => return encode_error_envelope(err),
        };
        instance.facade.cancel_sign_in();
        instance.store_proxy.clear_write_mode();
        if let Ok(mut attempts) = instance.auth_attempts.lock() {
            attempts.clear();
        }
        encode_success_envelope(UnitResponseDto { done: true }, false, false)
    }

    pub fn retry_cleanup(&self, owner_id: u64) -> Vec<u8> {
        let instance = match self.get_open(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let _call = match instance.enter_call() {
            Ok(g) => g,
            Err(err) => return encode_error_envelope(err),
        };
        if let Ok(mut attempts) = instance.auth_attempts.lock() {
            attempts.clear();
        }
        if let Ok(mut handles) = instance.media_handles.lock() {
            handles.clear();
        }
        match instance.facade.retry_cleanup() {
            Ok(status) => {
                // Verify bridge was not closed/quarantined while retry_cleanup was blocked.
                if let Err(err) = instance.check_open() {
                    return encode_error_envelope(err);
                }
                encode_success_envelope(
                    SessionStatusDto::from_facade(owner_id, status),
                    true,
                    false,
                )
            }
            Err(err) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
        }
    }

    /// Starts sign-in with secrets passed ONLY as separate bounded UTF-8 byte arrays
    /// (zeroized immediately after handoff, never embedded in JSON).
    pub fn begin_sign_in(
        &self,
        owner_id: u64,
        op_id: u64,
        req_json: &[u8],
        apple_id_bytes: &[u8],
        password_bytes: &[u8],
    ) -> Vec<u8> {
        let instance = match self.get_open(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: BeginSignInRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let store_attempt_id = req.store_attempt_id;
        let apple_id = match decode_bounded_secret_utf8(apple_id_bytes, MAX_APPLE_ID_BYTES) {
            Ok(s) => s,
            Err(err) => return encode_error_envelope(err),
        };
        let password_str = match decode_bounded_secret_utf8(password_bytes, MAX_PASSWORD_BYTES) {
            Ok(s) => s,
            Err(err) => return encode_error_envelope(err),
        };
        let password = match SecretPassword::new(password_str.as_str()) {
            Ok(p) => p,
            Err(err) => {
                return encode_error_envelope(BridgeErrorDto::from_facade_error(err.into()));
            }
        };
        drop(password_str);

        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };

        let current_gen = instance.facade.status().summary.generation;
        {
            let mut attempts = match instance.auth_attempts.lock() {
                Ok(g) => g,
                Err(_) => {
                    return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Unknown));
                }
            };
            if let Err(err) = attempts.claim_store_attempt(store_attempt_id, current_gen) {
                return encode_error_envelope(err);
            }
        }

        let _write_mode = instance
            .store_proxy
            .enter_write_mode(StoreWriteMode::InitialAttempt {
                attempt_id: store_attempt_id,
            });
        let result = instance.block_on(instance.facade.begin_sign_in(
            apple_id.as_str(),
            password,
            cancel.clone(),
        ));
        drop(apple_id);

        match result {
            Ok(Ok(outcome)) => {
                encode_sign_in_outcome(&instance, store_attempt_id, outcome, cancel.is_cancelled())
            }
            Ok(Err(err)) => {
                if let Ok(mut attempts) = instance.auth_attempts.lock() {
                    attempts.clear_active_if_matching(store_attempt_id);
                }
                encode_error_envelope(BridgeErrorDto::from_facade_error(err))
            }
            Err(err) => {
                if let Ok(mut attempts) = instance.auth_attempts.lock() {
                    attempts.clear_active_if_matching(store_attempt_id);
                }
                encode_error_envelope(err)
            }
        }
    }

    pub fn request_sms_code(&self, owner_id: u64, op_id: u64, req_json: &[u8]) -> Vec<u8> {
        let instance = match self.get_open(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: RequestSmsCodeRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let current_gen = instance.facade.status().summary.generation;
        let (_store_attempt_id, facade_attempt_id) = {
            let guard = match instance.auth_attempts.lock() {
                Ok(g) => g,
                Err(_) => {
                    return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Unknown));
                }
            };
            match guard.resolve(req.attempt, current_gen) {
                Ok(ids) => ids,
                Err(err) => return encode_error_envelope(err),
            }
        };

        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };

        match instance.block_on(instance.facade.request_sms_code(
            facade_attempt_id,
            req.phone_id,
            cancel,
        )) {
            Ok(Ok(challenge)) => {
                encode_success_envelope(SecondFactorChallengeDto::from(challenge), false, false)
            }
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    /// Submits a 2FA code bound to `attempt` with the code passed as a separate bounded
    /// secret UTF-8 byte array (zeroized immediately after handoff).
    pub fn verify_second_factor(
        &self,
        owner_id: u64,
        op_id: u64,
        req_json: &[u8],
        code_bytes: &[u8],
    ) -> Vec<u8> {
        let instance = match self.get_open(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: VerifySecondFactorRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let method = match req.to_verification_method() {
            Ok(m) => m,
            Err(err) => return encode_error_envelope(err),
        };
        let code = match decode_bounded_secret_utf8(code_bytes, MAX_VERIFICATION_CODE_BYTES) {
            Ok(c) => c,
            Err(err) => return encode_error_envelope(err),
        };
        let current_gen = instance.facade.status().summary.generation;
        let (store_attempt_id, facade_attempt_id) = {
            let guard = match instance.auth_attempts.lock() {
                Ok(g) => g,
                Err(_) => {
                    return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Unknown));
                }
            };
            match guard.resolve(req.attempt, current_gen) {
                Ok(ids) => ids,
                Err(err) => return encode_error_envelope(err),
            }
        };

        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };

        // Pass the EXACT SAME authoritative Secure `store_attempt_id` into `saveAtomicForAttempt`.
        let _write_mode = instance
            .store_proxy
            .enter_write_mode(StoreWriteMode::InitialAttempt {
                attempt_id: store_attempt_id,
            });
        let result = instance.block_on(instance.facade.verify_second_factor(
            facade_attempt_id,
            code.as_str(),
            method,
            cancel.clone(),
        ));
        drop(code);

        match result {
            Ok(Ok(outcome)) => {
                if !matches!(outcome, SignInOutcome::SecondFactorRequired { .. }) {
                    if let Ok(mut attempts) = instance.auth_attempts.lock() {
                        attempts.clear_active_if_matching(store_attempt_id);
                    }
                }
                encode_sign_in_outcome(&instance, store_attempt_id, outcome, cancel.is_cancelled())
            }
            Ok(Err(err)) => {
                if !matches!(err, FacadeError::Auth(icloud_auth::AuthError::InvalidCode)) {
                    if let Ok(mut attempts) = instance.auth_attempts.lock() {
                        attempts.clear_active_if_matching(store_attempt_id);
                    }
                }
                encode_error_envelope(BridgeErrorDto::from_facade_error(err))
            }
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn refresh_session(&self, owner_id: u64, op_id: u64) -> Vec<u8> {
        let instance = match self.get_open(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        let current_gen = instance.facade.status().summary.generation;
        let _write_mode = instance
            .store_proxy
            .enter_write_mode(StoreWriteMode::ActiveRefresh {
                expected_generation: current_gen,
            });
        match instance.block_on(instance.facade.refresh_session(cancel.clone())) {
            Ok(Ok(status)) => encode_success_envelope(
                SessionStatusDto::from_facade(owner_id, status),
                true,
                cancel.is_cancelled(),
            ),
            Ok(Err(err)) => {
                if instance.facade.status().summary.state != SessionStateKind::Active {
                    if let Ok(mut handles) = instance.media_handles.lock() {
                        handles.clear();
                    }
                }
                encode_error_envelope(BridgeErrorDto::from_facade_error(err))
            }
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn logout(&self, owner_id: u64, op_id: u64) -> Vec<u8> {
        let instance = match self.get_open(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        if let Ok(mut attempts) = instance.auth_attempts.lock() {
            attempts.clear();
        }
        if let Ok(mut cursors) = instance.scoped_cursors.lock() {
            cursors.clear();
        }
        if let Ok(mut handles) = instance.media_handles.lock() {
            handles.clear();
        }
        match instance.block_on(instance.facade.logout(cancel.clone())) {
            Ok(Ok(())) => {
                encode_success_envelope(UnitResponseDto { done: true }, true, cancel.is_cancelled())
            }
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    fn get_photos(&self, owner_id: u64) -> Result<Arc<BridgeInstance>, BridgeErrorDto> {
        let instance = self.get_open(owner_id)?;
        if instance.scope.service() != ScopedService::Photos {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation));
        }
        Ok(instance)
    }

    pub fn check_primary_zone(&self, owner_id: u64, op_id: u64) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(instance.facade.check_primary_zone(cancel)) {
            Ok(Ok(zone)) => encode_success_envelope(ZoneStatusDto::from(zone), false, false),
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn fetch_library_page(&self, owner_id: u64, op_id: u64, req_json: &[u8]) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: LibraryPageRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(instance.facade.fetch_library_page(req.into(), cancel)) {
            Ok(Ok(page)) => {
                let mut handles = match instance.media_handles.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::Unknown,
                        ));
                    }
                };
                let dto = project_photo_page_dto(owner_id, page, |h| handles.register(h));
                encode_success_envelope(dto, false, false)
            }
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn fetch_changes(&self, owner_id: u64, op_id: u64, req_json: &[u8]) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: ChangesRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(instance.facade.fetch_changes(req.into(), cancel)) {
            Ok(Ok(page)) => {
                let mut handles = match instance.media_handles.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::Unknown,
                        ));
                    }
                };
                let dto = project_changes_page_dto(owner_id, page, |h| handles.register(h));
                encode_success_envelope(dto, false, false)
            }
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn refresh_asset_urls(&self, owner_id: u64, op_id: u64, req_json: &[u8]) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: RefreshUrlsRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(instance.facade.refresh_asset_urls(req.into(), cancel)) {
            Ok(Ok(res)) => {
                let mut handles = match instance.media_handles.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::Unknown,
                        ));
                    }
                };
                let dto = project_refresh_urls_dto(owner_id, res, |h| handles.register(h));
                encode_success_envelope(dto, false, false)
            }
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn fetch_recently_deleted_page(
        &self,
        owner_id: u64,
        op_id: u64,
        req_json: &[u8],
    ) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: RecentlyDeletedPageRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(
            instance
                .facade
                .fetch_recently_deleted_page(req.into(), cancel),
        ) {
            Ok(Ok(page)) => {
                let mut handles = match instance.media_handles.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::Unknown,
                        ));
                    }
                };
                let dto = project_photo_page_dto(owner_id, page, |h| handles.register(h));
                encode_success_envelope(dto, false, false)
            }
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn fetch_recently_deleted_ids(
        &self,
        owner_id: u64,
        op_id: u64,
        req_json: &[u8],
    ) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: RecentlyDeletedIdsRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(instance.facade.fetch_recently_deleted_ids(
            req.start_continuation_marker,
            req.pagination.map(PaginationLimits::from),
            cancel,
        )) {
            Ok(Ok(ids)) => encode_success_envelope(RecentlyDeletedIdsDto::from(ids), false, false),
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn fetch_albums(&self, owner_id: u64, op_id: u64, req_json: &[u8]) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: FetchAlbumsRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(
            instance
                .facade
                .fetch_albums(req.pagination.map(PaginationLimits::from), cancel),
        ) {
            Ok(Ok(albums)) => encode_success_envelope(
                AlbumsListDto {
                    albums: albums.into_iter().map(Into::into).collect(),
                },
                false,
                false,
            ),
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn fetch_album_assets(&self, owner_id: u64, op_id: u64, req_json: &[u8]) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: AlbumAssetsRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(instance.facade.fetch_album_assets(req.into(), cancel)) {
            Ok(Ok(page)) => {
                let mut handles = match instance.media_handles.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::Unknown,
                        ));
                    }
                };
                let dto = project_album_assets_page_dto(owner_id, page, |h| handles.register(h));
                encode_success_envelope(dto, false, false)
            }
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn fetch_smart_album_page(&self, owner_id: u64, op_id: u64, req_json: &[u8]) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req_dto: SmartAlbumPageRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let req: SmartAlbumPageRequest = match req_dto.try_into() {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(instance.facade.fetch_smart_album_page(req, cancel)) {
            Ok(Ok(page)) => {
                let mut handles = match instance.media_handles.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return encode_error_envelope(BridgeErrorDto::simple(
                            BridgeErrorCode::Unknown,
                        ));
                    }
                };
                let dto = project_photo_page_dto(owner_id, page, |h| handles.register(h));
                encode_success_envelope(dto, false, false)
            }
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn fetch_counts(&self, owner_id: u64, op_id: u64, req_json: &[u8]) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req: CountsRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let (_permit, cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        match instance.block_on(instance.facade.fetch_counts(req.into(), cancel)) {
            Ok(Ok(counts)) => encode_success_envelope(LibraryCountsDto::from(counts), false, false),
            Ok(Err(err)) => encode_error_envelope(BridgeErrorDto::from_facade_error(err)),
            Err(err) => encode_error_envelope(err),
        }
    }

    pub fn download_media(&self, owner_id: u64, op_id: u64, req_json: &[u8]) -> Vec<u8> {
        let instance = match self.get_photos(owner_id) {
            Ok(i) => i,
            Err(err) => return encode_error_envelope(err),
        };
        let req_dto: DownloadMediaRequestDto = match decode_request_json(req_json) {
            Ok(r) => r,
            Err(err) => return encode_error_envelope(err),
        };
        let current_gen = instance.facade.status().summary.generation;
        let _resolved_handle = {
            let guard = match instance.media_handles.lock() {
                Ok(g) => g,
                Err(_) => {
                    return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Unknown));
                }
            };
            match guard.resolve(req_dto.handle, current_gen) {
                Ok(h) => h,
                Err(err) => return encode_error_envelope(err),
            }
        };
        let (_permit, _cancel, _op_guard) = match instance.begin_op(op_id) {
            Ok(v) => v,
            Err(err) => return encode_error_envelope(err),
        };
        // Review #9 / #10 integration gate: raw staged root is NOT callable in production.
        // Fail closed until the unified owner/epoch/generation staging lease with bounded
        // storage quotas and cache validation is aligned with the Secure agent and wired.
        encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::PolicyViolation))
    }
}

impl Default for BridgeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn encode_sign_in_outcome(
    instance: &BridgeInstance,
    store_attempt_id: u64,
    outcome: SignInOutcome,
    cancelled_after_commit: bool,
) -> Vec<u8> {
    match outcome {
        SignInOutcome::SecondFactorRequired {
            attempt_id,
            challenge,
        } => {
            let generation = instance.facade.status().summary.generation;
            let handle = match instance.auth_attempts.lock() {
                Ok(mut table) => {
                    match table.bind_facade_attempt(store_attempt_id, generation, attempt_id) {
                        Ok(h) => h,
                        Err(err) => return encode_error_envelope(err),
                    }
                }
                Err(_) => {
                    return encode_error_envelope(BridgeErrorDto::simple(BridgeErrorCode::Unknown));
                }
            };
            encode_success_envelope(
                SignInOutcomeDto::SecondFactorRequired {
                    attempt: handle,
                    challenge: SecondFactorChallengeDto::from(challenge),
                },
                false,
                false,
            )
        }
        SignInOutcome::Authenticated(status) => {
            if let Ok(mut attempts) = instance.auth_attempts.lock() {
                attempts.clear_active_if_matching(store_attempt_id);
            }
            encode_success_envelope(
                SignInOutcomeDto::Authenticated {
                    status: SessionStatusDto::from_facade(instance.owner_id, status),
                },
                true,
                cancelled_after_commit,
            )
        }
        SignInOutcome::RecoveryRequired(reason) => {
            if let Ok(mut attempts) = instance.auth_attempts.lock() {
                attempts.clear_active_if_matching(store_attempt_id);
            }
            encode_success_envelope(
                SignInOutcomeDto::RecoveryRequired {
                    reason: RecoveryReasonDto::from(reason),
                },
                false,
                false,
            )
        }
    }
}

fn is_abi_compatible(
    expected_major: u32,
    expected_minor: u32,
    expected_dto_version: u32,
    supported_major: u32,
    supported_minor: u32,
    supported_dto_version: u32,
) -> bool {
    expected_major == supported_major
        && expected_minor <= supported_minor
        && expected_dto_version == supported_dto_version
}

fn parse_create_config(
    req: &CreateBridgeRequestDto,
) -> Result<(usize, FacadeLimits), BridgeErrorDto> {
    let max_concurrent_ops = req.max_concurrent_ops.unwrap_or(DEFAULT_MAX_CONCURRENT_OPS);
    if max_concurrent_ops == 0 || max_concurrent_ops > MAX_CONFIGURABLE_CONCURRENT_OPS {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    }
    let max_media_handles = req.max_media_handles.unwrap_or(DEFAULT_MAX_MEDIA_HANDLES);
    if max_media_handles == 0 || max_media_handles > MAX_CONFIGURABLE_MEDIA_HANDLES {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    }
    let limits = FacadeLimits {
        max_media_handles,
        ..FacadeLimits::default()
    };
    limits
        .validate()
        .map_err(BridgeErrorDto::from_facade_error)?;
    Ok((max_concurrent_ops, limits))
}

fn decode_bounded_secret_utf8(
    bytes: &[u8],
    max_len: usize,
) -> Result<Zeroizing<String>, BridgeErrorDto> {
    if bytes.is_empty() {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    }
    if bytes.len() > max_len || bytes.len() > MAX_SECRET_BYTES {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::PayloadTooLarge));
    }
    if bytes.contains(&0) {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::InvalidUtf8))?;
    Ok(Zeroizing::new(text.to_owned()))
}
