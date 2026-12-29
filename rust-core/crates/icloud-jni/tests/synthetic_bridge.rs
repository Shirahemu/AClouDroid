//! Offline synthetic integration tests for `icloud-jni`.
//!
//! Covers:
//! - ABI handshake & versioned strict UTF-8 JSON DTO validation (<= 1 MiB, deny_unknown_fields)
//! - Owner handle lifetime, cross-owner isolation, and idempotent close
//! - 2FA attempt-bound lifecycle & stale attempt rejection
//! - Media handle generation isolation & post-logout invalidation
//! - Exact pre-commit vs post-commit cancellation semantics
//! - Bounded operation queue (`QUEUE_FULL`)
//! - Callback reentrancy guard (`REENTRANCY_DENIED`) on blocking store worker
//! - Panic boundary (`INTERNAL_PANIC` without leaking panic payloads)
//! - Zero raw URLs/cookies/headers/secrets in responses and errors

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use icloud_auth::{AuthHeaderSnapshot, AuthHttpClient, AuthHttpFuture, AuthHttpResponse};
use icloud_jni::error::internal_panic_envelope_bytes;
use icloud_jni::jni_abi::{
    decode_first_apk_no_restore_load_frame, decode_is_cleanup_pending_status,
    decode_loaded_record_frame, is_valid_session_client_id,
};
use icloud_jni::protocol::{
    AbiHandshakeRequestDto, AbiHandshakeResponseDto, BeginSignInRequestDto, CreateBridgeRequestDto,
    CreateBridgeResponseDto, DTO_SCHEMA_VERSION, DownloadMediaRequestDto, ExpectedMediaKindDto,
    JNI_ABI_MAJOR, JNI_ABI_MINOR, LibraryPageRequestDto, MAX_DTO_JSON_BYTES, MediaSizeClassDto,
    OpaqueAuthAttemptHandleDto, PhotoPageDto, RegionDto, RequestSmsCodeRequestDto,
    ResponseEnvelope, SessionStateKindDto, SessionStatusDto, SignInOutcomeDto, UnitResponseDto,
    VerificationMethodKindDto, VerifySecondFactorRequestDto,
};
use icloud_jni::{
    BridgeErrorCode, BridgeRegistry, CallbackReentrancyGuard, SessionStoreBackendAdapter,
    StoreBackend,
};
use icloud_photos::{BoxFuture, MediaRequest, MediaStreamResponse, PhotosError};
use icloud_photos_facade::{AccountPhotosFacade, MediaHttpClient};
use icloud_policy::RequestScope;
use icloud_session::{
    InMemorySessionStore, SessionHandle, SessionHttpClient, SessionHttpFuture, SessionHttpResponse,
    SessionStore, SessionStoreError, StoredSessionRecord,
};
use icloud_transport::{AuthRequest, Request, SecretValue, TransportError};
use icloud_types::Region;
use serde::de::DeserializeOwned;

struct ScriptedAuth {
    auth_responses: Mutex<VecDeque<Result<AuthHttpResponse, TransportError>>>,
    session_responses: Mutex<VecDeque<Result<SessionHttpResponse, TransportError>>>,
    delay_before_auth: Duration,
}

impl ScriptedAuth {
    fn new(
        auth_responses: Vec<Result<AuthHttpResponse, TransportError>>,
        session_responses: Vec<Result<SessionHttpResponse, TransportError>>,
    ) -> Self {
        Self {
            auth_responses: Mutex::new(auth_responses.into()),
            session_responses: Mutex::new(session_responses.into()),
            delay_before_auth: Duration::ZERO,
        }
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay_before_auth = delay;
        self
    }
}

impl AuthHttpClient for ScriptedAuth {
    fn send_auth<'a>(&'a self, _request: AuthRequest) -> AuthHttpFuture<'a> {
        let delay = self.delay_before_auth;
        let next = self
            .auth_responses
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or(Err(TransportError::ProtocolError));
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            next
        })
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

struct ScriptedSession {
    responses: Mutex<VecDeque<Result<SessionHttpResponse, TransportError>>>,
    delay: Duration,
}

impl ScriptedSession {
    fn empty() -> Self {
        Self {
            responses: Mutex::new(VecDeque::new()),
            delay: Duration::ZERO,
        }
    }

    fn with_responses(
        responses: Vec<Result<SessionHttpResponse, TransportError>>,
        delay: Duration,
    ) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            delay,
        }
    }
}

impl SessionHttpClient for ScriptedSession {
    fn send<'a>(&'a self, _request: Request) -> SessionHttpFuture<'a> {
        let delay = self.delay;
        let next = self
            .responses
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or(Err(TransportError::ProtocolError));
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            next
        })
    }
}

struct UnusedMedia;
impl MediaHttpClient for UnusedMedia {
    fn send_cookie_free_media(
        &self,
        _req: MediaRequest,
    ) -> BoxFuture<'_, Result<MediaStreamResponse, PhotosError>> {
        Box::pin(async move { Err(PhotosError::Cancelled) })
    }
}

fn decode_env<T: DeserializeOwned>(
    bytes: &[u8],
) -> Result<ResponseEnvelope<T>, Box<dyn std::error::Error>> {
    let env: ResponseEnvelope<T> = serde_json::from_slice(bytes)?;
    assert_eq!(env.schema_version, DTO_SCHEMA_VERSION);
    Ok(env)
}

type SyntheticAuthScript = (
    Vec<Result<AuthHttpResponse, TransportError>>,
    Vec<Result<SessionHttpResponse, TransportError>>,
);

fn two_factor_auth_responses() -> Result<SyntheticAuthScript, Box<dyn std::error::Error>> {
    let auth = vec![
        // SignInInit
        Ok(AuthHttpResponse {
            status: 200,
            final_scope: RequestScope::Auth,
            auth_headers: AuthHeaderSnapshot::default(),
            body: Bytes::from_static(
                br#"{"iteration":100,"salt":"MDEyMzQ1Njc4OWFiY2RlZg==","protocol":"s2k","b":"EtaH","c":"c-1"}"#,
            ),
        }),
        // SignInComplete -> 409 HSA2
        Ok(AuthHttpResponse {
            status: 409,
            final_scope: RequestScope::Auth,
            auth_headers: AuthHeaderSnapshot {
                scnt: Some(SecretValue::new("scnt-syn-1")?),
                apple_id_session_id: Some(SecretValue::new("sid-syn-1")?),
                ..AuthHeaderSnapshot::default()
            },
            body: Bytes::from_static(br#"{"authType":"hsa2"}"#),
        }),
        // AuthOptions
        Ok(AuthHttpResponse {
            status: 200,
            final_scope: RequestScope::Auth,
            auth_headers: AuthHeaderSnapshot::default(),
            body: Bytes::from_static(
                r#"{"phoneNumberVerification":{"trustedPhoneNumbers":[{"id":1,"numberWithDialCode":"•••• 42"}]},"trustedDeviceCount":1}"#
                    .as_bytes(),
            ),
        }),
        // TriggerTrustedDevicePush
        Ok(AuthHttpResponse {
            status: 202,
            final_scope: RequestScope::Auth,
            auth_headers: AuthHeaderSnapshot::default(),
            body: Bytes::new(),
        }),
        // VerifyTrustedDeviceCode
        Ok(AuthHttpResponse {
            status: 204,
            final_scope: RequestScope::Auth,
            auth_headers: AuthHeaderSnapshot::default(),
            body: Bytes::new(),
        }),
        // TrustBrowser
        Ok(AuthHttpResponse {
            status: 204,
            final_scope: RequestScope::Auth,
            auth_headers: AuthHeaderSnapshot {
                apple_session_token: Some(SecretValue::new("ds-sess-syn")?),
                apple_twosv_trust_token: Some(SecretValue::new("trust-syn")?),
                ..AuthHeaderSnapshot::default()
            },
            body: Bytes::new(),
        }),
    ];
    let session = vec![Ok(SessionHttpResponse {
        status: 200,
        final_scope: RequestScope::Session(Region::Global),
        content_type: Some("application/json".to_owned()),
        retry_after_secs: None,
        set_cookies: vec![
            SecretValue::new("X-APPLE-WEBAUTH-TOKEN=tok-syn; Domain=.icloud.com; Path=/; Secure")?,
            SecretValue::new(
                "X-APPLE-WEBAUTH-HSA-TRUST=hsa-syn; Domain=.icloud.com; Path=/; Secure",
            )?,
            SecretValue::new(
                "X-APPLE-WEBAUTH-PCS-CloudKit=pcs-syn; Domain=.icloud.com; Path=/; Secure",
            )?,
        ],
        body: Bytes::from_static(
            br#"{"dsInfo":{"dsid":"9990777","hsaVersion":2},"webservices":{"ckdatabasews":{"url":"https://p42-ckdatabasews.icloud.com:443"}}}"#,
        ),
    })];
    Ok((auth, session))
}

fn create_synthetic_bridge(
    registry: &BridgeRegistry,
    auth: Arc<ScriptedAuth>,
    session_client: Arc<ScriptedSession>,
    store: impl StoreBackend,
    max_concurrent_ops: Option<usize>,
) -> Result<u64, Box<dyn std::error::Error>> {
    let req = serde_json::to_vec(&CreateBridgeRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        region: RegionDto::Global,
        max_concurrent_ops,
        max_media_handles: Some(64),
    })?;
    let resp_bytes =
        registry.create_bridge_with_facade(&req, store, move |region, store_proxy, limits| {
            let session = SessionHandle::new(region, session_client, store_proxy)?;
            AccountPhotosFacade::from_parts(region, auth, session, Arc::new(UnusedMedia), limits)
        });
    let env: ResponseEnvelope<CreateBridgeResponseDto> = decode_env(&resp_bytes)?;
    assert!(env.ok);
    let data = env.data.ok_or("missing create response data")?;
    Ok(data.owner_id)
}

#[test]
fn handshake_and_strict_utf8_dto_bounds() -> Result<(), Box<dyn std::error::Error>> {
    let registry = BridgeRegistry::new();

    // 1. Valid handshake
    let ok_req = serde_json::to_vec(&AbiHandshakeRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        expected_abi_major: JNI_ABI_MAJOR,
        expected_abi_minor: JNI_ABI_MINOR,
        expected_dto_schema_version: DTO_SCHEMA_VERSION,
    })?;
    let env: ResponseEnvelope<AbiHandshakeResponseDto> = decode_env(&registry.handshake(&ok_req))?;
    assert!(env.ok);
    let data = env.data.ok_or("missing handshake data")?;
    assert!(data.compatible);
    assert_eq!(data.max_dto_bytes, MAX_DTO_JSON_BYTES);

    // 2. Major version mismatch fails closed
    let bad_major = serde_json::to_vec(&AbiHandshakeRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        expected_abi_major: JNI_ABI_MAJOR + 1,
        expected_abi_minor: 0,
        expected_dto_schema_version: DTO_SCHEMA_VERSION,
    })?;
    let env_bad: ResponseEnvelope<()> = decode_env(&registry.handshake(&bad_major))?;
    assert!(!env_bad.ok);
    assert_eq!(
        env_bad.error.map(|e| e.code),
        Some(BridgeErrorCode::AbiMismatch)
    );

    // 3. Invalid UTF-8 rejected
    let invalid_utf8 = [0xFFu8, 0xFE, 0xFD];
    let env_utf8: ResponseEnvelope<()> = decode_env(&registry.handshake(&invalid_utf8))?;
    assert!(!env_utf8.ok);
    assert_eq!(
        env_utf8.error.map(|e| e.code),
        Some(BridgeErrorCode::InvalidUtf8)
    );

    // 4. Payload > 1 MiB rejected before decode
    let oversized = vec![b' '; MAX_DTO_JSON_BYTES + 1];
    let env_big: ResponseEnvelope<()> = decode_env(&registry.handshake(&oversized))?;
    assert!(!env_big.ok);
    assert_eq!(
        env_big.error.map(|e| e.code),
        Some(BridgeErrorCode::PayloadTooLarge)
    );

    // 5. Unknown field rejected (`deny_unknown_fields`)
    let extra_field = br#"{"schemaVersion":1,"expectedAbiMajor":1,"expectedAbiMinor":0,"expectedDtoSchemaVersion":1,"unexpected":true}"#;
    let env_extra: ResponseEnvelope<()> = decode_env(&registry.handshake(extra_field))?;
    assert!(!env_extra.ok);
    assert_eq!(
        env_extra.error.map(|e| e.code),
        Some(BridgeErrorCode::InvalidRequest)
    );

    Ok(())
}

#[test]
fn lifetime_idempotent_close_and_owner_isolation() -> Result<(), Box<dyn std::error::Error>> {
    let registry = BridgeRegistry::new();
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(vec![], vec![])),
        Arc::new(ScriptedSession::empty()),
        SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
        None,
    )?;

    let status_env: ResponseEnvelope<SessionStatusDto> =
        decode_env(&registry.get_status(owner_id))?;
    assert!(status_env.ok);
    assert_eq!(
        status_env.data.map(|d| d.summary.state),
        Some(SessionStateKindDto::SignedOut)
    );

    // First close succeeds
    let close1: ResponseEnvelope<UnitResponseDto> = decode_env(&registry.close_bridge(owner_id))?;
    assert!(close1.ok);

    // Second close is idempotent
    let close2: ResponseEnvelope<UnitResponseDto> = decode_env(&registry.close_bridge(owner_id))?;
    assert!(close2.ok);

    // Use after close fails closed with HandleClosed
    let after: ResponseEnvelope<SessionStatusDto> = decode_env(&registry.get_status(owner_id))?;
    assert!(!after.ok);
    assert_eq!(
        after.error.map(|e| e.code),
        Some(BridgeErrorCode::HandleClosed)
    );

    // Invalid handle (0) fails closed with InvalidHandle
    let zero: ResponseEnvelope<SessionStatusDto> = decode_env(&registry.get_status(0))?;
    assert!(!zero.ok);
    assert_eq!(
        zero.error.map(|e| e.code),
        Some(BridgeErrorCode::InvalidHandle)
    );

    Ok(())
}

#[test]
fn two_factor_attempt_bound_and_stale_attempt_rejection() -> Result<(), Box<dyn std::error::Error>>
{
    let registry = BridgeRegistry::new();
    let (auth_resps, sess_resps) = two_factor_auth_responses()?;
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_resps, sess_resps)),
        Arc::new(ScriptedSession::empty()),
        SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
        None,
    )?;

    let begin_req = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: 1,
    })?;
    let begin_raw = registry.begin_sign_in(
        owner_id,
        1,
        &begin_req,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    );
    // Verify secrets and raw tokens do not appear in serialized DTO
    let begin_text = std::str::from_utf8(&begin_raw)?;
    assert!(!begin_text.contains("synthetic-pass"));
    assert!(!begin_text.contains("scnt-syn-1"));

    let begin_env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&begin_raw)?;
    assert!(begin_env.ok);
    assert!(!begin_env.committed);
    let attempt = match begin_env.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected SecondFactorRequired, got {other:?}").into()),
    };
    assert_eq!(attempt.owner_id, owner_id);

    // Cross-owner attempt rejected with InvalidHandle
    let wrong_owner_req = serde_json::to_vec(&RequestSmsCodeRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt: OpaqueAuthAttemptHandleDto {
            owner_id: owner_id + 99,
            attempt_id: attempt.attempt_id,
            session_generation: attempt.session_generation,
        },
        phone_id: 1,
    })?;
    let wrong_owner_env: ResponseEnvelope<()> =
        decode_env(&registry.request_sms_code(owner_id, 2, &wrong_owner_req))?;
    assert!(!wrong_owner_env.ok);
    assert_eq!(
        wrong_owner_env.error.map(|e| e.code),
        Some(BridgeErrorCode::InvalidHandle)
    );

    // Valid verify_second_factor commits session
    let verify_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let verify_raw = registry.verify_second_factor(owner_id, 3, &verify_req, b"123456");
    let verify_text = std::str::from_utf8(&verify_raw)?;
    assert!(!verify_text.contains("tok-syn"));
    assert!(!verify_text.contains("9990777"));
    assert!(!verify_text.contains("ckdatabasews"));

    let verify_env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&verify_raw)?;
    assert!(verify_env.ok);
    assert!(verify_env.committed);
    assert!(!verify_env.cancelled_after_commit);
    assert!(matches!(
        verify_env.data,
        Some(SignInOutcomeDto::Authenticated { .. })
    ));

    // Replaying the already-consumed attempt fails closed with StaleAttempt
    let replay_env: ResponseEnvelope<SignInOutcomeDto> =
        decode_env(&registry.verify_second_factor(owner_id, 4, &verify_req, b"123456"))?;
    assert!(!replay_env.ok);
    assert_eq!(
        replay_env.error.map(|e| e.code),
        Some(BridgeErrorCode::StaleAttempt)
    );

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn cancellation_before_commit_point_aborts_without_establishing_session()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = Arc::new(BridgeRegistry::new());
    let (auth_resps, sess_resps) = two_factor_auth_responses()?;
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_resps, sess_resps).with_delay(Duration::from_millis(120))),
        Arc::new(ScriptedSession::empty()),
        SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
        None,
    )?;

    let reg_bg = Arc::clone(&registry);
    let handle = thread::spawn(move || {
        let begin_req = serde_json::to_vec(&BeginSignInRequestDto {
            schema_version: DTO_SCHEMA_VERSION,
            store_attempt_id: 1,
        })
        .unwrap_or_default();
        reg_bg.begin_sign_in(
            owner_id,
            77,
            &begin_req,
            b"synthetic@example.invalid",
            b"synthetic-pass",
        )
    });

    thread::sleep(Duration::from_millis(25));
    let cancel_env: ResponseEnvelope<UnitResponseDto> =
        decode_env(&registry.cancel_operation(owner_id, 77))?;
    assert!(cancel_env.ok);

    let result_bytes = handle.join().map_err(|_| "worker panicked")?;
    let env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&result_bytes)?;
    assert!(!env.ok);
    assert!(!env.committed);
    assert_eq!(env.error.map(|e| e.code), Some(BridgeErrorCode::Cancelled));

    let status_env: ResponseEnvelope<SessionStatusDto> =
        decode_env(&registry.get_status(owner_id))?;
    assert_eq!(
        status_env.data.map(|d| d.summary.state),
        Some(SessionStateKindDto::SignedOut)
    );

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn cancellation_after_commit_point_surfaces_committed_result()
-> Result<(), Box<dyn std::error::Error>> {
    struct CancelAfterCommitStore {
        inner: InMemorySessionStore,
        registry: Arc<BridgeRegistry>,
        owner_id: Arc<Mutex<u64>>,
        op_id: u64,
        cancelled: Arc<AtomicBool>,
    }

    impl StoreBackend for CancelAfterCommitStore {
        fn save_atomic_for_attempt(
            &mut self,
            attempt_id: u64,
            record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            if attempt_id == 0 || record.generation == 0 {
                return Err(SessionStoreError::WriteFailed);
            }
            self.inner.save_atomic(record)?;
            // Simulate cancellation arriving strictly AFTER durable commit succeeded,
            // while still inside the operation before the response returns to Kotlin.
            // Note: we spawn a separate thread to signal cancel_operation so we don't trigger
            // the same-thread reentrancy guard!
            let reg = Arc::clone(&self.registry);
            let owner = self.owner_id.lock().ok().map(|g| *g).unwrap_or(0);
            let op_id = self.op_id;
            let flag = Arc::clone(&self.cancelled);
            let _ = thread::spawn(move || {
                let _ = reg.cancel_operation(owner, op_id);
                flag.store(true, Ordering::Release);
            })
            .join();
            Ok(())
        }

        fn save_active_refresh(
            &mut self,
            expected_generation: u64,
            record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            if expected_generation == 0 || record.generation != expected_generation {
                return Err(SessionStoreError::WriteFailed);
            }
            self.inner.save_atomic(record)
        }

        fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
            self.inner.load()
        }

        fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError> {
            self.inner.mark_cleanup_pending()
        }

        fn complete_cleanup(&mut self) -> Result<(), SessionStoreError> {
            self.inner.complete_cleanup()
        }

        fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError> {
            self.inner.is_cleanup_pending()
        }
    }

    let registry = Arc::new(BridgeRegistry::new());
    let owner_slot = Arc::new(Mutex::new(0u64));
    let cancelled_flag = Arc::new(AtomicBool::new(false));
    let (auth_resps, sess_resps) = two_factor_auth_responses()?;
    let store = CancelAfterCommitStore {
        inner: InMemorySessionStore::new(),
        registry: Arc::clone(&registry),
        owner_id: Arc::clone(&owner_slot),
        op_id: 2,
        cancelled: Arc::clone(&cancelled_flag),
    };

    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_resps, sess_resps)),
        Arc::new(ScriptedSession::empty()),
        store,
        None,
    )?;
    if let Ok(mut g) = owner_slot.lock() {
        *g = owner_id;
    }

    let begin_req = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: 1,
    })?;
    let begin_env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        1,
        &begin_req,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    let attempt = match begin_env.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected 2FA, got {other:?}").into()),
    };

    let verify_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let verify_env: ResponseEnvelope<SignInOutcomeDto> =
        decode_env(&registry.verify_second_factor(owner_id, 2, &verify_req, b"123456"))?;
    assert!(cancelled_flag.load(Ordering::Acquire));
    assert!(verify_env.ok);
    assert!(verify_env.committed);
    assert!(verify_env.cancelled_after_commit);
    assert!(matches!(
        verify_env.data,
        Some(SignInOutcomeDto::Authenticated { .. })
    ));

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn bounded_queue_rejects_excess_concurrent_ops_with_queue_full()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = Arc::new(BridgeRegistry::new());
    let (auth_resps, sess_resps) = two_factor_auth_responses()?;
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_resps, sess_resps).with_delay(Duration::from_millis(120))),
        Arc::new(ScriptedSession::empty()),
        SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
        Some(1), // max_concurrent_ops = 1
    )?;

    let barrier = Arc::new(Barrier::new(2));
    let reg_bg = Arc::clone(&registry);
    let b_bg = Arc::clone(&barrier);
    let t = thread::spawn(move || {
        let req = serde_json::to_vec(&BeginSignInRequestDto {
            schema_version: DTO_SCHEMA_VERSION,
            store_attempt_id: 1,
        })
        .unwrap_or_default();
        b_bg.wait();
        reg_bg.begin_sign_in(owner_id, 10, &req, b"a@example.invalid", b"pw")
    });

    barrier.wait();
    thread::sleep(Duration::from_millis(25));

    // Second concurrent op while semaphore(1) is occupied must fail closed with QueueFull
    let second_env: ResponseEnvelope<()> = decode_env(&registry.check_primary_zone(owner_id, 11))?;
    assert!(!second_env.ok);
    assert_eq!(
        second_env.error.map(|e| e.code),
        Some(BridgeErrorCode::QueueFull)
    );

    let _ = t.join();
    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn reentrant_call_inside_store_callback_is_denied_without_deadlock()
-> Result<(), Box<dyn std::error::Error>> {
    struct ReentrantStore {
        registry: Arc<BridgeRegistry>,
        owner_id: Arc<Mutex<u64>>,
        observed_reentrancy_denied: Arc<AtomicBool>,
    }

    impl StoreBackend for ReentrantStore {
        fn save_atomic_for_attempt(
            &mut self,
            _attempt_id: u64,
            _record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            let owner = self.owner_id.lock().ok().map(|g| *g).unwrap_or(0);
            let bytes = self.registry.get_status(owner);
            if let Ok(env) = serde_json::from_slice::<ResponseEnvelope<SessionStatusDto>>(&bytes) {
                if env.error.map(|e| e.code) == Some(BridgeErrorCode::ReentrancyDenied) {
                    self.observed_reentrancy_denied
                        .store(true, Ordering::Release);
                }
            }
            Ok(())
        }

        fn save_active_refresh(
            &mut self,
            _expected_generation: u64,
            _record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            Ok(())
        }

        fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
            Ok(None)
        }

        fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError> {
            Ok(())
        }

        fn complete_cleanup(&mut self) -> Result<(), SessionStoreError> {
            Ok(())
        }

        fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError> {
            Ok(false)
        }
    }

    let registry = Arc::new(BridgeRegistry::new());
    let owner_slot = Arc::new(Mutex::new(0u64));
    let observed = Arc::new(AtomicBool::new(false));
    let (auth_resps, sess_resps) = two_factor_auth_responses()?;
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_resps, sess_resps)),
        Arc::new(ScriptedSession::empty()),
        ReentrantStore {
            registry: Arc::clone(&registry),
            owner_id: Arc::clone(&owner_slot),
            observed_reentrancy_denied: Arc::clone(&observed),
        },
        None,
    )?;
    if let Ok(mut g) = owner_slot.lock() {
        *g = owner_id;
    }

    let begin_req = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: 1,
    })?;
    let begin_env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        1,
        &begin_req,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    let attempt = match begin_env.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected 2FA, got {other:?}").into()),
    };

    let verify_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let _ = registry.verify_second_factor(owner_id, 2, &verify_req, b"123456");
    assert!(observed.load(Ordering::Acquire));

    // Direct thread-local guard check
    {
        let _guard = CallbackReentrancyGuard::enter();
        let env: ResponseEnvelope<SessionStatusDto> = decode_env(&registry.get_status(owner_id))?;
        assert!(!env.ok);
        assert_eq!(
            env.error.map(|e| e.code),
            Some(BridgeErrorCode::ReentrancyDenied)
        );
    }

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn media_handle_invalidated_after_logout_and_no_raw_urls_exported()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = BridgeRegistry::new();
    let (auth_resps, sess_resps) = two_factor_auth_responses()?;
    let ck_page_body = Bytes::from_static(
        br#"{
            "records": [
                {
                    "recordName": "asset-1",
                    "recordType": "CPLAsset",
                    "fields": {
                        "masterRef": {"value": {"recordName": "master-1"}},
                        "assetDate": {"value": 1700000000000}
                    }
                },
                {
                    "recordName": "master-1",
                    "recordType": "CPLMaster",
                    "fields": {
                        "itemType": {"value": "public.jpeg"},
                        "resJPEGThumbRes": {
                            "value": {
                                "downloadURL": "https://cvws.icloud-content.com/B/secret-signed-token/thumb.jpg?o=abc"
                            }
                        }
                    }
                }
            ]
        }"#,
    );
    let session_client = Arc::new(ScriptedSession::with_responses(
        vec![
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::Session(Region::Global),
                content_type: Some("application/json".to_owned()),
                retry_after_secs: None,
                set_cookies: vec![],
                body: ck_page_body,
            }),
            // Logout remote response
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::Session(Region::Global),
                content_type: Some("application/json".to_owned()),
                retry_after_secs: None,
                set_cookies: vec![],
                body: Bytes::from_static(b"{}"),
            }),
        ],
        Duration::ZERO,
    ));

    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_resps, sess_resps)),
        session_client,
        SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
        None,
    )?;

    // Sign in
    let begin_req = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: 1,
    })?;
    let begin_env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        1,
        &begin_req,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    let attempt = match begin_env.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected 2FA, got {other:?}").into()),
    };
    let verify_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let _ = registry.verify_second_factor(owner_id, 2, &verify_req, b"123456");

    // Fetch library page -> opaque MediaHandle, ZERO raw signed URLs in JSON
    let page_req = serde_json::to_vec(&LibraryPageRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        continuation_marker: None,
        results_limit: 50,
    })?;
    let page_raw = registry.fetch_library_page(owner_id, 3, &page_req);
    let page_text = std::str::from_utf8(&page_raw)?;
    assert!(!page_text.contains("cvws.icloud-content.com"));
    assert!(!page_text.contains("secret-signed-token"));

    let page_env: ResponseEnvelope<PhotoPageDto> = decode_env(&page_raw)?;
    assert!(page_env.ok);
    let thumb_handle = page_env
        .data
        .and_then(|p| p.photos.into_iter().next())
        .and_then(|item| item.master)
        .and_then(|m| m.thumb_handle)
        .ok_or("expected opaque thumb_handle")?;
    assert_eq!(thumb_handle.owner_id, owner_id);

    // Logout clears media handles
    let logout_env: ResponseEnvelope<UnitResponseDto> = decode_env(&registry.logout(owner_id, 4))?;
    assert!(logout_env.ok);
    assert!(logout_env.committed);

    // Using old MediaHandle after logout fails closed without touching filesystem or network
    let dl_req = serde_json::to_vec(&DownloadMediaRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        handle: thumb_handle,
        size_class: MediaSizeClassDto::Thumbnail,
        expected_kind: ExpectedMediaKindDto::PreviewImage,
        range: None,
        max_bytes_override: None,
        artifact_key: "thumb_asset_1".to_owned(),
    })?;
    let dl_env: ResponseEnvelope<()> = decode_env(&registry.download_media(owner_id, 5, &dl_req))?;
    assert!(!dl_env.ok);
    assert_eq!(
        dl_env.error.map(|e| e.code),
        Some(BridgeErrorCode::SessionInvalidated)
    );

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn trusted_staged_media_root_enforces_no_follow_traversal_and_generation_isolation()
-> Result<(), Box<dyn std::error::Error>> {
    use icloud_jni::handles::TrustedStagedMediaRoot;

    // Relative root is rejected fail-closed
    assert_eq!(
        TrustedStagedMediaRoot::new("relative/path")
            .err()
            .map(|e| e.code),
        Some(BridgeErrorCode::PolicyViolation)
    );

    let base = std::env::temp_dir().join(format!("icloud_jni_staged_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base)?;

    let canonical_base = std::fs::canonicalize(&base)?;
    let root_str = canonical_base.to_str().ok_or("non-utf8 temp dir")?;
    let trusted = TrustedStagedMediaRoot::new(root_str)?;

    // Safe artifact key produces generation-scoped temp & final paths inside trusted root
    let (temp_p, final_p, rel) = trusted.resolve_staged_destination(1, 3, 9, "thumb_asset-1")?;
    assert_eq!(rel, "gen-3/thumb_asset-1");
    assert!(temp_p.starts_with(&canonical_base));
    assert!(final_p.starts_with(&canonical_base));
    assert_ne!(temp_p, final_p);

    // Generation/epoch isolation: distinct generations map to distinct gen-<N> directories
    let (_, final_gen4, rel_gen4) =
        trusted.resolve_staged_destination(1, 4, 10, "thumb_asset-1")?;
    assert_eq!(rel_gen4, "gen-4/thumb_asset-1");
    assert_ne!(final_p.parent(), final_gen4.parent());

    // Path traversal, separators, dots, and empty keys are rejected fail-closed
    for bad_key in ["", "..", "../escape", "a/b", "a\\b", "foo.bar", "key\0nul"] {
        assert_eq!(
            trusted
                .resolve_staged_destination(1, 3, 10, bad_key)
                .err()
                .map(|e| e.code),
            Some(BridgeErrorCode::PolicyViolation)
        );
    }

    // Unix symlink no-follow verification (root, gen-<N>, final_path, and temp_path)
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link_root = base.join("symlink_root");
        symlink(&base, &link_root)?;
        let link_str = link_root.to_str().ok_or("non-utf8 link")?;
        assert_eq!(
            TrustedStagedMediaRoot::new(link_str).err().map(|e| e.code),
            Some(BridgeErrorCode::PolicyViolation)
        );

        let gen_link = base.join("gen-99");
        symlink(&base, &gen_link)?;
        assert_eq!(
            trusted
                .resolve_staged_destination(1, 99, 11, "valid_key")
                .err()
                .map(|e| e.code),
            Some(BridgeErrorCode::PolicyViolation)
        );

        let gen3_dir = canonical_base.join("gen-3");
        let target_file = canonical_base.join("outside.bin");
        std::fs::write(&target_file, b"x")?;
        symlink(&target_file, gen3_dir.join("sym_final"))?;
        assert_eq!(
            trusted
                .resolve_staged_destination(1, 3, 12, "sym_final")
                .err()
                .map(|e| e.code),
            Some(BridgeErrorCode::PolicyViolation)
        );
        symlink(&target_file, gen3_dir.join(".tmp-1-13-sym_temp"))?;
        assert_eq!(
            trusted
                .resolve_staged_destination(1, 3, 13, "sym_temp")
                .err()
                .map(|e| e.code),
            Some(BridgeErrorCode::PolicyViolation)
        );
    }

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

fn build_load_frame(
    tag: u8,
    region: u8,
    generation: u64,
    dsid: &[u8],
    client_id: &[u8],
    cookie: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut frame = Vec::new();
    frame.push(tag);
    frame.push(region);
    frame.extend_from_slice(&generation.to_be_bytes());
    frame.extend_from_slice(&(u16::try_from(dsid.len())?).to_be_bytes());
    frame.extend_from_slice(dsid);
    frame.extend_from_slice(&(u16::try_from(client_id.len())?).to_be_bytes());
    frame.extend_from_slice(client_id);
    frame.extend_from_slice(&(u32::try_from(cookie.len())?).to_be_bytes());
    frame.extend_from_slice(cookie);
    Ok(frame)
}

#[test]
fn client_id_strict_boundaries_and_load_frame_fail_closed() -> Result<(), Box<dyn std::error::Error>>
{
    let cid_1 = "a";
    let cid_64 = "Az09-_".repeat(10) + "Ab1_"; // exact 64 ASCII bytes
    let cid_65 = format!("{cid_64}x");
    assert_eq!(cid_64.len(), 64);
    assert_eq!(cid_65.len(), 65);

    // Exact length boundaries: 1 and 64 accepted verbatim; 0 and 65 rejected
    assert!(!is_valid_session_client_id(b""));
    assert!(is_valid_session_client_id(cid_1.as_bytes()));
    assert!(is_valid_session_client_id(cid_64.as_bytes()));
    assert!(!is_valid_session_client_id(cid_65.as_bytes()));

    // Exact preservation (no trim, no normalization, no case folding)
    let valid_mixed = build_load_frame(
        0x01,
        0x01,
        5,
        b"9990001",
        cid_64.as_bytes(),
        b"X-APPLE-WEBAUTH-TOKEN=tok",
    )?;
    let decoded = decode_loaded_record_frame(&valid_mixed)?
        .ok_or("expected valid 64-byte clientId record")?;
    assert_eq!(decoded.client_id, cid_64);

    let valid_one = build_load_frame(
        0x01,
        0x02,
        0,
        b"1",
        cid_1.as_bytes(),
        b"X-APPLE-WEBAUTH-TOKEN=t",
    )?;
    let decoded_one =
        decode_loaded_record_frame(&valid_one)?.ok_or("expected valid 1-byte clientId record")?;
    assert_eq!(decoded_one.client_id, "a");
    assert_eq!(decoded_one.region, Region::MainlandChina);

    // Forbidden clientId lengths (0, 65) and characters (no trim/normalization)
    let bad_client_ids: &[&[u8]] = &[
        b"",
        cid_65.as_bytes(),
        b" abc",
        b"abc ",
        b"a b",
        b"a.b",
        b"a/b",
        b"a\\b",
        b"a:b",
        b"a@b",
        b"a+b",
        b"a\0b",
        b"a\rb",
        b"a\nb",
        "clïent".as_bytes(),
        "клиент".as_bytes(),
    ];
    for bad in bad_client_ids {
        assert!(!is_valid_session_client_id(bad));
        let frame = build_load_frame(0x01, 0x01, 1, b"9990001", bad, b"X-APPLE-WEBAUTH-TOKEN=tok")?;
        assert_eq!(
            decode_loaded_record_frame(&frame).err(),
            Some(SessionStoreError::ReadFailed)
        );
    }

    // DSID with leading/trailing whitespace must also fail closed (no trim)
    let spaced_dsid = build_load_frame(
        0x01,
        0x01,
        1,
        b" 9990001 ",
        b"client-1",
        b"X-APPLE-WEBAUTH-TOKEN=tok",
    )?;
    assert_eq!(
        decode_loaded_record_frame(&spaced_dsid).err(),
        Some(SessionStoreError::ReadFailed)
    );

    // Load frame tag & corruption boundary matrix
    assert!(decode_loaded_record_frame(&[0x00])?.is_none());
    assert_eq!(
        decode_loaded_record_frame(&[0x00, 0x00]).err(),
        Some(SessionStoreError::ReadFailed)
    );
    assert_eq!(
        decode_loaded_record_frame(&[0x02]).err(),
        Some(SessionStoreError::ReadFailed)
    );
    for unknown_tag in [0x03u8, 0x04, 0x7F, 0xFF] {
        assert_eq!(
            decode_loaded_record_frame(&[unknown_tag]).err(),
            Some(SessionStoreError::ReadFailed)
        );
    }
    // Truncated and trailing-byte corrupt frames
    assert_eq!(
        decode_loaded_record_frame(&valid_mixed[..valid_mixed.len() - 1]).err(),
        Some(SessionStoreError::ReadFailed)
    );
    let mut with_trailing = valid_mixed.clone();
    with_trailing.push(0x00);
    assert_eq!(
        decode_loaded_record_frame(&with_trailing).err(),
        Some(SessionStoreError::ReadFailed)
    );
    // Invalid region wire code
    let bad_region = build_load_frame(
        0x01,
        0x03,
        1,
        b"9990001",
        b"client-1",
        b"X-APPLE-WEBAUTH-TOKEN=tok",
    )?;
    assert_eq!(
        decode_loaded_record_frame(&bad_region).err(),
        Some(SessionStoreError::ReadFailed)
    );

    // Tri-state isCleanupPending() decoding: 0 = false, 1 = true, 2 = READ_FAILED, others fail-closed
    assert_eq!(decode_is_cleanup_pending_status(0), Ok(false));
    assert_eq!(decode_is_cleanup_pending_status(1), Ok(true));
    assert_eq!(
        decode_is_cleanup_pending_status(2),
        Err(SessionStoreError::ReadFailed)
    );
    for invalid_status in [-1, 3, 4, 100, i32::MIN, i32::MAX] {
        assert_eq!(
            decode_is_cleanup_pending_status(invalid_status),
            Err(SessionStoreError::ReadFailed)
        );
    }

    Ok(())
}

#[test]
fn panic_boundary_and_binary_load_frame_validation() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = catch_unwind(AssertUnwindSafe(|| -> Vec<u8> {
        panic!("sensitive-secret-in-panic-payload");
    }))
    .unwrap_or_else(|_| internal_panic_envelope_bytes());

    let text = std::str::from_utf8(&bytes)?;
    assert!(!text.contains("sensitive-secret-in-panic-payload"));
    let env: ResponseEnvelope<()> = decode_env(&bytes)?;
    assert!(!env.ok);
    assert_eq!(
        env.error.map(|e| e.code),
        Some(BridgeErrorCode::InternalPanic)
    );

    // Binary load frame decoding: empty, valid, and malformed
    assert!(decode_loaded_record_frame(&[0u8])?.is_none());
    assert_eq!(
        decode_loaded_record_frame(&[2u8]).err(),
        Some(SessionStoreError::ReadFailed)
    );
    assert_eq!(
        decode_loaded_record_frame(&[]).err(),
        Some(SessionStoreError::ReadFailed)
    );

    let mut frame = Vec::new();
    frame.push(1u8); // LOAD_TAG_RECORD
    frame.push(0x01u8); // GLOBAL
    frame.extend_from_slice(&7u64.to_be_bytes());
    let dsid = b"9990001";
    frame.extend_from_slice(&(u16::try_from(dsid.len())?).to_be_bytes());
    frame.extend_from_slice(dsid);
    let cid = b"client-1";
    frame.extend_from_slice(&(u16::try_from(cid.len())?).to_be_bytes());
    frame.extend_from_slice(cid);
    let cookie = b"X-APPLE-WEBAUTH-TOKEN=abc";
    frame.extend_from_slice(&(u32::try_from(cookie.len())?).to_be_bytes());
    frame.extend_from_slice(cookie);

    let decoded =
        decode_loaded_record_frame(&frame)?.ok_or("expected decoded StoredSessionRecord")?;
    assert_eq!(decoded.region, Region::Global);
    assert_eq!(decoded.generation, 7);
    assert_eq!(decoded.dsid.as_str(), "9990001");
    assert_eq!(decoded.client_id, "client-1");
    assert_eq!(
        decoded.cookie_header.expose_secret(),
        "X-APPLE-WEBAUTH-TOKEN=abc"
    );

    // First-APK no-restore policy: ONLY exact [0x00] returns Ok(None); 0x01 record, 0x02,
    // empty, and trailing bytes all fail closed with ReadFailed.
    assert!(decode_first_apk_no_restore_load_frame(&[0x00])?.is_none());
    assert_eq!(
        decode_first_apk_no_restore_load_frame(&frame).err(),
        Some(SessionStoreError::ReadFailed)
    );
    assert_eq!(
        decode_first_apk_no_restore_load_frame(&[0x02]).err(),
        Some(SessionStoreError::ReadFailed)
    );
    assert_eq!(
        decode_first_apk_no_restore_load_frame(&[]).err(),
        Some(SessionStoreError::ReadFailed)
    );
    assert_eq!(
        decode_first_apk_no_restore_load_frame(&[0x00, 0x00]).err(),
        Some(SessionStoreError::ReadFailed)
    );

    Ok(())
}

#[test]
fn canonical_dto_field_names_and_kotlin_request_roundtrip() -> Result<(), Box<dyn std::error::Error>>
{
    let registry = BridgeRegistry::new();

    // Verify raw stagedMediaRoot is rejected fail-closed (`deny_unknown_fields`, Review #9/#10)
    let raw_root_create = br#"{"schemaVersion":1,"region":"GLOBAL","stagedMediaRoot":"/tmp/evil"}"#;
    let raw_root_env: ResponseEnvelope<()> = decode_env(&registry.create_bridge_with_facade(
        raw_root_create,
        SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
        |region, store_proxy, limits| {
            let session =
                SessionHandle::new(region, Arc::new(ScriptedSession::empty()), store_proxy)?;
            AccountPhotosFacade::from_parts(
                region,
                Arc::new(ScriptedAuth::new(vec![], vec![])),
                session,
                Arc::new(UnusedMedia),
                limits,
            )
        },
    ))?;
    assert!(!raw_root_env.ok);
    assert_eq!(
        raw_root_env.error.map(|e| e.code),
        Some(BridgeErrorCode::InvalidRequest)
    );

    // Verify Rust emits canonical `"hasCloudKitPcs"` (uppercase K) matching Kotlin StrictJsonCodec
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(vec![], vec![])),
        Arc::new(ScriptedSession::empty()),
        SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
        None,
    )?;
    let status_raw = registry.get_status(owner_id);
    let status_json = std::str::from_utf8(&status_raw)?;
    assert!(status_json.contains("\"hasCloudKitPcs\":false"));
    assert!(!status_json.contains("\"hasCloudkitPcs\""));

    // Verify Rust decodes real Kotlin-encoded request JSONs cleanly
    let kotlin_handshake = br#"{"schemaVersion":1,"expectedAbiMajor":1,"expectedAbiMinor":0,"expectedDtoSchemaVersion":1}"#;
    let hs_env: ResponseEnvelope<AbiHandshakeResponseDto> =
        decode_env(&registry.handshake(kotlin_handshake))?;
    assert!(hs_env.ok);

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn pending_cancellation_before_op_registration_aborts_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = BridgeRegistry::new();
    let (auth_resps, sess_resps) = two_factor_auth_responses()?;
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_resps, sess_resps)),
        Arc::new(ScriptedSession::empty()),
        SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
        None,
    )?;

    // Cancel op_id=555 BEFORE begin_sign_in registers op_id=555!
    let cancel_env: ResponseEnvelope<UnitResponseDto> =
        decode_env(&registry.cancel_operation(owner_id, 555))?;
    assert!(cancel_env.ok);
    assert_eq!(cancel_env.data.map(|d| d.done), Some(true));

    let begin_req = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: 1,
    })?;
    let begin_env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        555,
        &begin_req,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    assert!(!begin_env.ok);
    assert!(!begin_env.committed);
    assert_eq!(
        begin_env.error.map(|e| e.code),
        Some(BridgeErrorCode::Cancelled)
    );

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn store_worker_bounded_shutdown_quarantines_on_timeout() -> Result<(), Box<dyn std::error::Error>>
{
    use icloud_jni::StoreWorkerHandle;

    struct BlockingStore {
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
    }

    impl StoreBackend for BlockingStore {
        fn save_atomic_for_attempt(
            &mut self,
            _attempt_id: u64,
            _record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            Ok(())
        }
        fn save_active_refresh(
            &mut self,
            _expected_generation: u64,
            _record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            Ok(())
        }
        fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
            Ok(None)
        }
        fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError> {
            self.entered.wait();
            self.release.wait();
            Ok(())
        }
        fn complete_cleanup(&mut self) -> Result<(), SessionStoreError> {
            Ok(())
        }
        fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError> {
            Ok(false)
        }
    }

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let (worker, proxy) = StoreWorkerHandle::spawn(BlockingStore {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    })?;

    let proxy_bg = proxy.clone();
    let caller = thread::spawn(move || proxy_bg.mark_cleanup_pending());
    entered.wait();

    // Shutdown times out cleanly instead of hanging forever and marks worker quarantined
    let joined = worker.shutdown_with_timeout(Duration::from_millis(30));
    assert!(!joined);
    assert!(worker.is_quarantined());
    assert_eq!(
        proxy.is_cleanup_pending(),
        Err(SessionStoreError::ReadFailed)
    );

    // Unblock background thread so test process exits cleanly
    release.wait();
    let _ = caller.join();
    Ok(())
}

#[test]
fn operation_table_never_evicts_confirmed_cancel_and_rejects_replay()
-> Result<(), Box<dyn std::error::Error>> {
    use icloud_jni::handles::OperationTable;
    use icloud_jni::protocol::MAX_CANCELLATION_HANDLES_PER_BRIDGE;

    let mut table = OperationTable::new();

    // Fill all 64 pending cancellation slots (1..=64)
    assert_eq!(table.cancel(1), Ok(true));
    for id in 2..=(MAX_CANCELLATION_HANDLES_PER_BRIDGE as u64) {
        assert_eq!(table.cancel(id), Ok(true));
    }

    // Duplicate cancel of already-pending ID 1 is idempotent Ok(true)
    assert_eq!(table.cancel(1), Ok(true));

    // Saturation: 65th brand-new pending cancel fails closed with QueueFull (NEVER evicts 1!)
    assert_eq!(
        table
            .cancel((MAX_CANCELLATION_HANDLES_PER_BRIDGE as u64) + 1)
            .err()
            .map(|e| e.code),
        Some(BridgeErrorCode::QueueFull)
    );

    // Delayed start for op_id = 1 MUST still observe the acknowledged cancellation!
    assert_eq!(
        table.register(1).err().map(|e| e.code),
        Some(BridgeErrorCode::Cancelled)
    );

    // Replay of already-consumed op_id = 1 fails closed with Conflict
    assert_eq!(
        table.register(1).err().map(|e| e.code),
        Some(BridgeErrorCode::Conflict)
    );

    // Late cancel of already-completed op_id = 1 returns Ok(false) without consuming a slot
    assert_eq!(table.cancel(1), Ok(false));

    // Now 1 slot is free, so op_id = 65 can be cancelled
    assert_eq!(
        table.cancel((MAX_CANCELLATION_HANDLES_PER_BRIDGE as u64) + 1),
        Ok(true)
    );

    // Out-of-order delayed registration works cleanly
    let tok_100 = table.register(100)?;
    assert!(!tok_100.is_cancelled());
    table.remove(100);
    let tok_99 = table.register(99)?;
    assert!(!tok_99.is_cancelled());
    table.remove(99);
    // Replaying 99 or 100 now fails closed with Conflict
    assert_eq!(
        table.register(99).err().map(|e| e.code),
        Some(BridgeErrorCode::Conflict)
    );
    assert_eq!(
        table.register(100).err().map(|e| e.code),
        Some(BridgeErrorCode::Conflict)
    );

    Ok(())
}

#[test]
fn close_bounded_does_not_deadlock_on_blocked_retry_cleanup_and_retains_owner_until_drained()
-> Result<(), Box<dyn std::error::Error>> {
    struct BlockedCleanupStore {
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
        cleanup_pending: AtomicBool,
    }

    impl StoreBackend for BlockedCleanupStore {
        fn save_atomic_for_attempt(
            &mut self,
            _attempt_id: u64,
            _record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            Ok(())
        }
        fn save_active_refresh(
            &mut self,
            _expected_generation: u64,
            _record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            Ok(())
        }
        fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
            Ok(None)
        }
        fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError> {
            self.cleanup_pending.store(true, Ordering::Release);
            Ok(())
        }
        fn complete_cleanup(&mut self) -> Result<(), SessionStoreError> {
            self.entered.wait();
            self.release.wait();
            self.cleanup_pending.store(false, Ordering::Release);
            Ok(())
        }
        fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError> {
            Ok(self.cleanup_pending.load(Ordering::Acquire))
        }
    }

    let registry = Arc::new(BridgeRegistry::new());
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(vec![], vec![])),
        Arc::new(ScriptedSession::empty()),
        BlockedCleanupStore {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            cleanup_pending: AtomicBool::new(true),
        },
        None,
    )?;

    // T1 enters retry_cleanup (holds session_transition_lock) and blocks inside complete_cleanup
    let reg_t1 = Arc::clone(&registry);
    let t1 = thread::spawn(move || reg_t1.retry_cleanup(owner_id));
    entered.wait();

    // T2 calls close_bridge_with_timeout: MUST NOT deadlock on session_transition_lock!
    // Must return TIMEOUT (retryable) and retain owner_id in registry until drained.
    let close_timeout_env: ResponseEnvelope<UnitResponseDto> =
        decode_env(&registry.close_bridge_with_timeout(owner_id, Duration::from_millis(40)))?;
    assert!(!close_timeout_env.ok);
    assert_eq!(
        close_timeout_env.error.as_ref().map(|e| e.code),
        Some(BridgeErrorCode::Timeout)
    );
    assert_eq!(
        close_timeout_env.error.as_ref().map(|e| e.is_retryable),
        Some(true)
    );

    // Concurrent normal calls while quarantined fail closed with HandleClosed
    let status_env: ResponseEnvelope<SessionStatusDto> =
        decode_env(&registry.get_status(owner_id))?;
    assert!(!status_env.ok);
    assert_eq!(
        status_env.error.map(|e| e.code),
        Some(BridgeErrorCode::HandleClosed)
    );

    // Unblock T1 -> late completion must NOT publish a post-close commit
    release.wait();
    let t1_bytes = t1.join().map_err(|_| "t1 panicked")?;
    let t1_env: ResponseEnvelope<SessionStatusDto> = decode_env(&t1_bytes)?;
    assert!(!t1_env.ok);
    assert_eq!(
        t1_env.error.map(|e| e.code),
        Some(BridgeErrorCode::HandleClosed)
    );

    // Retry close now drains cleanly, removes owner_id, and returns ok = true
    let close_ok: ResponseEnvelope<UnitResponseDto> =
        decode_env(&registry.close_bridge_with_timeout(owner_id, Duration::from_secs(1)))?;
    assert!(close_ok.ok);

    // Second close is idempotent
    let close_idem: ResponseEnvelope<UnitResponseDto> =
        decode_env(&registry.close_bridge(owner_id))?;
    assert!(close_idem.ok);

    Ok(())
}

#[test]
fn attempt_bound_store_abi_rejects_unscoped_save_and_separates_active_refresh()
-> Result<(), Box<dyn std::error::Error>> {
    use icloud_jni::{StoreWorkerHandle, StoreWriteMode};
    use icloud_session::Dsid;

    struct RecordingStore {
        initial_attempts: Arc<Mutex<Vec<(u64, u64)>>>,
        active_refreshes: Arc<Mutex<Vec<u64>>>,
    }

    impl StoreBackend for RecordingStore {
        fn save_atomic_for_attempt(
            &mut self,
            attempt_id: u64,
            record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            if let Ok(mut g) = self.initial_attempts.lock() {
                g.push((attempt_id, record.generation));
            }
            Ok(())
        }

        fn save_active_refresh(
            &mut self,
            expected_generation: u64,
            _record: &StoredSessionRecord,
        ) -> Result<(), SessionStoreError> {
            if let Ok(mut g) = self.active_refreshes.lock() {
                g.push(expected_generation);
            }
            Ok(())
        }

        fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
            Ok(None)
        }
        fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError> {
            Ok(())
        }
        fn complete_cleanup(&mut self) -> Result<(), SessionStoreError> {
            Ok(())
        }
        fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError> {
            Ok(false)
        }
    }

    let initial_attempts = Arc::new(Mutex::new(Vec::new()));
    let active_refreshes = Arc::new(Mutex::new(Vec::new()));
    let (worker, proxy) = StoreWorkerHandle::spawn(RecordingStore {
        initial_attempts: Arc::clone(&initial_attempts),
        active_refreshes: Arc::clone(&active_refreshes),
    })?;

    let rec_gen1 = StoredSessionRecord {
        region: Region::Global,
        dsid: Dsid::parse("9990001")?,
        generation: 1,
        cookie_header: SecretValue::new("X-APPLE-WEBAUTH-TOKEN=tok")?,
        client_id: "client-1".to_owned(),
    };

    // 1. Legacy un-scoped save_atomic without StoreWriteMode MUST fail closed (no bypass)
    assert_eq!(
        proxy.save_atomic(&rec_gen1),
        Err(SessionStoreError::WriteFailed)
    );

    // 2. Attempt-bound initial save routes to save_atomic_for_attempt
    {
        let _guard = proxy.enter_write_mode(StoreWriteMode::InitialAttempt { attempt_id: 9 });
        assert_eq!(proxy.save_atomic(&rec_gen1), Ok(()));
    }
    assert_eq!(
        initial_attempts.lock().ok().map(|g| g.clone()),
        Some(vec![(9, 1)])
    );

    // 3. Separate active refresh rejects mismatched generation and succeeds on matching generation
    {
        let _guard = proxy.enter_write_mode(StoreWriteMode::ActiveRefresh {
            expected_generation: 2,
        });
        assert_eq!(
            proxy.save_atomic(&rec_gen1),
            Err(SessionStoreError::WriteFailed)
        );
    }
    {
        let _guard = proxy.enter_write_mode(StoreWriteMode::ActiveRefresh {
            expected_generation: 1,
        });
        assert_eq!(proxy.save_atomic(&rec_gen1), Ok(()));
    }
    assert_eq!(
        active_refreshes.lock().ok().map(|g| g.clone()),
        Some(vec![1])
    );

    worker.shutdown();
    Ok(())
}

#[test]
fn shared_cross_language_fixtures_parse_strictly() -> Result<(), Box<dyn std::error::Error>> {
    use icloud_jni::protocol::{
        AlbumAssetsRequestDto, ChangesRequestDto, CountsRequestDto, FetchAlbumsRequestDto,
        RefreshUrlsRequestDto, SmartAlbumPageRequestDto, decode_request_json,
    };

    let fixtures_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join("docs/protocol/jni/fixtures");

    let reqs_raw = std::fs::read_to_string(fixtures_dir.join("kotlin_to_rust_requests.json"))?;
    let reqs: serde_json::Value = serde_json::from_str(&reqs_raw)?;

    let to_bytes = |key: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let v = reqs.get(key).ok_or("missing request fixture key")?;
        Ok(serde_json::to_vec(v)?)
    };

    let _: AbiHandshakeRequestDto = decode_request_json(&to_bytes("handshake")?)?;
    let _: CreateBridgeRequestDto = decode_request_json(&to_bytes("createBridge")?)?;
    let _: BeginSignInRequestDto = decode_request_json(&to_bytes("beginSignIn")?)?;
    let _: RequestSmsCodeRequestDto = decode_request_json(&to_bytes("requestSmsCode")?)?;
    let _: VerifySecondFactorRequestDto = decode_request_json(&to_bytes("verifySecondFactor")?)?;
    let _: LibraryPageRequestDto = decode_request_json(&to_bytes("fetchLibraryPage")?)?;
    let _: ChangesRequestDto = decode_request_json(&to_bytes("fetchChanges")?)?;
    let _: RefreshUrlsRequestDto = decode_request_json(&to_bytes("refreshAssetUrls")?)?;
    let _: FetchAlbumsRequestDto = decode_request_json(&to_bytes("fetchAlbums")?)?;
    let _: AlbumAssetsRequestDto = decode_request_json(&to_bytes("fetchAlbumAssets")?)?;
    let _: SmartAlbumPageRequestDto = decode_request_json(&to_bytes("fetchSmartAlbumPage")?)?;
    let _: CountsRequestDto = decode_request_json(&to_bytes("fetchCounts")?)?;
    let _: DownloadMediaRequestDto = decode_request_json(&to_bytes("downloadMedia")?)?;

    // Verify rust_to_kotlin_envelopes.json round-trips through Rust ResponseEnvelope types
    let envs_raw = std::fs::read_to_string(fixtures_dir.join("rust_to_kotlin_envelopes.json"))?;
    let envs: serde_json::Value = serde_json::from_str(&envs_raw)?;
    let status_val = envs
        .get("sessionStatusActive")
        .ok_or("missing sessionStatusActive")?;
    let status_bytes = serde_json::to_vec(status_val)?;
    let status_env: ResponseEnvelope<SessionStatusDto> = decode_env(&status_bytes)?;
    assert!(status_env.ok);
    assert_eq!(
        status_env.data.map(|d| d.summary.has_cloudkit_pcs),
        Some(true)
    );
    let page_val = envs
        .get("photoPageWithOpaqueHandle")
        .ok_or("missing photoPageWithOpaqueHandle")?;
    let page_env: ResponseEnvelope<PhotoPageDto> = decode_env(&serde_json::to_vec(page_val)?)?;
    assert!(page_env.ok);

    Ok(())
}

/// Synthetic model of the Secure Kotlin `SessionStorageCoordinator` authority:
/// - `authorize_sign_in_attempt()` issues a monotonic positive ID bound to the current READY epoch.
/// - Re-issuing supersedes any prior authorized attempt.
/// - `save_atomic_for_attempt` only accepts the currently authorized attempt ID and consumes it on commit.
/// - Rejected writes (stale attempt, wrong epoch, active refresh while not active) NEVER consume the
///   currently authorized attempt B.
#[derive(Default)]
struct SyntheticSecureCoordinatorState {
    next_attempt_id: u64,
    active_attempt_id: Option<u64>,
    committed_generation: Option<u64>,
    committed_attempts: Vec<u64>,
    rejected_attempts: Vec<u64>,
    rejected_refreshes: Vec<u64>,
    cleanup_pending: bool,
    force_commit_uncertain: bool,
}

#[derive(Clone)]
struct SyntheticSecureCoordinator {
    state: Arc<Mutex<SyntheticSecureCoordinatorState>>,
}

impl SyntheticSecureCoordinator {
    fn new(start_at: u64) -> Self {
        Self {
            state: Arc::new(Mutex::new(SyntheticSecureCoordinatorState {
                next_attempt_id: start_at,
                ..SyntheticSecureCoordinatorState::default()
            })),
        }
    }

    fn authorize_sign_in_attempt(&self) -> Result<u64, Box<dyn std::error::Error>> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| "coordinator mutex poisoned")?;
        g.next_attempt_id = g.next_attempt_id.saturating_add(1);
        let id = g.next_attempt_id;
        g.active_attempt_id = Some(id);
        Ok(id)
    }

    fn revoke_attempt(&self, attempt_id: u64) -> Result<(), Box<dyn std::error::Error>> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| "coordinator mutex poisoned")?;
        if g.active_attempt_id == Some(attempt_id) {
            g.active_attempt_id = None;
        }
        Ok(())
    }

    fn set_force_commit_uncertain(&self, enable: bool) -> Result<(), Box<dyn std::error::Error>> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| "coordinator mutex poisoned")?;
        g.force_commit_uncertain = enable;
        Ok(())
    }
}

impl StoreBackend for SyntheticSecureCoordinator {
    fn save_atomic_for_attempt(
        &mut self,
        attempt_id: u64,
        record: &StoredSessionRecord,
    ) -> Result<(), SessionStoreError> {
        let Ok(mut g) = self.state.lock() else {
            return Err(SessionStoreError::WriteFailed);
        };
        if attempt_id == 0 || record.generation == 0 || g.cleanup_pending {
            g.rejected_attempts.push(attempt_id);
            return Err(SessionStoreError::WriteFailed);
        }
        if g.active_attempt_id != Some(attempt_id) {
            g.rejected_attempts.push(attempt_id);
            return Err(SessionStoreError::WriteFailed);
        }
        if g.force_commit_uncertain {
            g.active_attempt_id = None;
            g.cleanup_pending = true;
            return Err(SessionStoreError::CommitUncertain);
        }
        g.active_attempt_id = None;
        g.committed_generation = Some(record.generation);
        g.committed_attempts.push(attempt_id);
        Ok(())
    }

    fn save_active_refresh(
        &mut self,
        expected_generation: u64,
        record: &StoredSessionRecord,
    ) -> Result<(), SessionStoreError> {
        let Ok(mut g) = self.state.lock() else {
            return Err(SessionStoreError::WriteFailed);
        };
        if expected_generation == 0
            || record.generation != expected_generation
            || g.cleanup_pending
            || g.committed_generation != Some(expected_generation)
        {
            g.rejected_refreshes.push(expected_generation);
            return Err(SessionStoreError::WriteFailed);
        }
        Ok(())
    }

    fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
        Ok(None)
    }

    fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError> {
        let Ok(mut g) = self.state.lock() else {
            return Err(SessionStoreError::CleanupFailed);
        };
        g.cleanup_pending = true;
        g.active_attempt_id = None;
        g.committed_generation = None;
        Ok(())
    }

    fn complete_cleanup(&mut self) -> Result<(), SessionStoreError> {
        let Ok(mut g) = self.state.lock() else {
            return Err(SessionStoreError::CleanupFailed);
        };
        g.cleanup_pending = false;
        g.active_attempt_id = None;
        g.committed_generation = None;
        Ok(())
    }

    fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError> {
        let Ok(g) = self.state.lock() else {
            return Err(SessionStoreError::ReadFailed);
        };
        Ok(g.cleanup_pending)
    }
}

#[test]
fn authoritative_attempt_id_flows_through_two_factor_and_commit()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = BridgeRegistry::new();
    let coordinator = SyntheticSecureCoordinator::new(41);
    let (auth_resps, sess_resps) = two_factor_auth_responses()?;
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_resps, sess_resps)),
        Arc::new(ScriptedSession::empty()),
        coordinator.clone(),
        None,
    )?;

    // Zero storeAttemptId is rejected fail-closed
    let zero_req = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: 0,
    })?;
    let zero_env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        1,
        &zero_req,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    assert!(!zero_env.ok);
    assert_eq!(
        zero_env.error.map(|e| e.code),
        Some(BridgeErrorCode::InvalidRequest)
    );

    // Authorize A -> challenge -> submit 2FA A -> commit A (exact ID 42 delivered to store)
    let attempt_a_id = coordinator.authorize_sign_in_attempt()?;
    assert_eq!(attempt_a_id, 42);
    let begin_req = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: attempt_a_id,
    })?;
    let begin_env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        2,
        &begin_req,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    assert!(begin_env.ok);
    let attempt = match begin_env.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected 2FA challenge, got {other:?}").into()),
    };
    assert_eq!(attempt.attempt_id, attempt_a_id);

    let verify_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let verify_env: ResponseEnvelope<SignInOutcomeDto> =
        decode_env(&registry.verify_second_factor(owner_id, 3, &verify_req, b"123456"))?;
    assert!(verify_env.ok);
    assert!(verify_env.committed);

    {
        let g = coordinator
            .state
            .lock()
            .map_err(|_| "coordinator mutex poisoned")?;
        assert_eq!(g.committed_attempts, vec![42]);
        assert!(g.rejected_attempts.is_empty());
    }

    // Reusing attempt_a_id (42) fails closed with Conflict
    let reuse_env: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        4,
        &begin_req,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    assert!(!reuse_env.ok);
    assert_eq!(
        reuse_env.error.map(|e| e.code),
        Some(BridgeErrorCode::Conflict)
    );

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn cancelled_attempt_a_then_attempt_b_rejects_delayed_a_legacy_and_active_refresh_without_consuming_b()
-> Result<(), Box<dyn std::error::Error>> {
    use icloud_jni::{StoreWorkerHandle, StoreWriteMode};
    use icloud_session::Dsid;

    let registry = BridgeRegistry::new();
    let coordinator = SyntheticSecureCoordinator::new(100);
    let (mut auth_a, mut sess_a) = two_factor_auth_responses()?;
    let (auth_b, sess_b) = two_factor_auth_responses()?;
    // Attempt A consumes only the first 4 auth calls (SignInInit, 409, AuthOptions, Push) before cancel
    auth_a.truncate(4);
    auth_a.extend(auth_b);
    sess_a.clear();
    sess_a.extend(sess_b);

    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_a, sess_a)),
        Arc::new(ScriptedSession::empty()),
        coordinator.clone(),
        None,
    )?;

    // 1. Authorize A (101) -> challenge A
    let id_a = coordinator.authorize_sign_in_attempt()?;
    assert_eq!(id_a, 101);
    let req_a = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: id_a,
    })?;
    let begin_a: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        1,
        &req_a,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    let attempt_a = match begin_a.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected 2FA A, got {other:?}").into()),
    };
    assert_eq!(attempt_a.attempt_id, id_a);

    // 2. Cancel A
    let cancel_a: ResponseEnvelope<UnitResponseDto> =
        decode_env(&registry.cancel_sign_in(owner_id))?;
    assert!(cancel_a.ok);
    coordinator.revoke_attempt(id_a)?;

    // 3. Authorize B (102) -> challenge B
    let id_b = coordinator.authorize_sign_in_attempt()?;
    assert_eq!(id_b, 102);
    let req_b = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: id_b,
    })?;
    let begin_b: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        2,
        &req_b,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    let attempt_b = match begin_b.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected 2FA B, got {other:?}").into()),
    };
    assert_eq!(attempt_b.attempt_id, id_b);

    // 4. Delayed A (verify_second_factor(A)) is rejected AND does NOT consume B
    let verify_a_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt: attempt_a,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let delayed_a: ResponseEnvelope<SignInOutcomeDto> =
        decode_env(&registry.verify_second_factor(owner_id, 3, &verify_a_req, b"123456"))?;
    assert!(!delayed_a.ok);
    assert_eq!(
        delayed_a.error.map(|e| e.code),
        Some(BridgeErrorCode::StaleAttempt)
    );

    // 5. Direct delayed A save, legacy unscoped save_atomic, and save_active_refresh are all rejected
    //    AND B remains unconsumed on the coordinator!
    let (probe_worker, probe_proxy) = StoreWorkerHandle::spawn(coordinator.clone())?;
    let probe_record = StoredSessionRecord {
        region: Region::Global,
        dsid: Dsid::parse("9990777")?,
        generation: 1,
        cookie_header: SecretValue::new("X-APPLE-WEBAUTH-TOKEN=tok")?,
        client_id: "client-1".to_owned(),
    };
    // Legacy unscoped save_atomic fails closed
    assert_eq!(
        probe_proxy.save_atomic(&probe_record),
        Err(SessionStoreError::WriteFailed)
    );
    // Delayed attempt A save fails closed
    {
        let _g = probe_proxy.enter_write_mode(StoreWriteMode::InitialAttempt { attempt_id: id_a });
        assert_eq!(
            probe_proxy.save_atomic(&probe_record),
            Err(SessionStoreError::WriteFailed)
        );
    }
    // Active refresh while no active session fails closed
    {
        let _g = probe_proxy.enter_write_mode(StoreWriteMode::ActiveRefresh {
            expected_generation: 1,
        });
        assert_eq!(
            probe_proxy.save_atomic(&probe_record),
            Err(SessionStoreError::WriteFailed)
        );
    }
    probe_worker.shutdown();

    // Verify B is still authorized (not consumed by rejected calls)
    {
        let g = coordinator
            .state
            .lock()
            .map_err(|_| "coordinator mutex poisoned")?;
        assert_eq!(g.active_attempt_id, Some(id_b));
        assert_eq!(g.rejected_attempts, vec![id_a]);
        assert_eq!(g.rejected_refreshes, vec![1]);
    }

    // 6. Commit B succeeds with authoritative ID 102
    let verify_b_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt: attempt_b,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let commit_b: ResponseEnvelope<SignInOutcomeDto> =
        decode_env(&registry.verify_second_factor(owner_id, 4, &verify_b_req, b"123456"))?;
    assert!(commit_b.ok);
    assert!(commit_b.committed);

    {
        let g = coordinator
            .state
            .lock()
            .map_err(|_| "coordinator mutex poisoned")?;
        assert_eq!(g.committed_attempts, vec![id_b]);
        assert_eq!(g.active_attempt_id, None);
    }

    // 7. Retry A after B committed is rejected (Conflict on begin_sign_in, StaleAttempt on 2FA)
    let retry_a_begin: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        5,
        &req_a,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    assert!(!retry_a_begin.ok);
    assert_eq!(
        retry_a_begin.error.map(|e| e.code),
        Some(BridgeErrorCode::Conflict)
    );
    let retry_a_2fa: ResponseEnvelope<SignInOutcomeDto> =
        decode_env(&registry.verify_second_factor(owner_id, 6, &verify_a_req, b"123456"))?;
    assert!(!retry_a_2fa.ok);
    assert_eq!(
        retry_a_2fa.error.map(|e| e.code),
        Some(BridgeErrorCode::StaleAttempt)
    );

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn superseded_two_factor_attempt_a_rejected_without_disturbing_attempt_b()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = BridgeRegistry::new();
    let coordinator = SyntheticSecureCoordinator::new(200);
    let (mut auth_a, _) = two_factor_auth_responses()?;
    let (auth_b, sess_b) = two_factor_auth_responses()?;
    auth_a.truncate(4);
    auth_a.extend(auth_b);

    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_a, sess_b)),
        Arc::new(ScriptedSession::empty()),
        coordinator.clone(),
        None,
    )?;

    // Authorize A (201) -> challenge A
    let id_a = coordinator.authorize_sign_in_attempt()?;
    let req_a = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: id_a,
    })?;
    let begin_a: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        1,
        &req_a,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    let attempt_a = match begin_a.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected 2FA A, got {other:?}").into()),
    };

    // Authorize B (202, supersedes A directly without explicit cancel_sign_in) -> challenge B
    let id_b = coordinator.authorize_sign_in_attempt()?;
    let req_b = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: id_b,
    })?;
    let begin_b: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        2,
        &req_b,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    let attempt_b = match begin_b.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected 2FA B, got {other:?}").into()),
    };
    assert_eq!(attempt_b.attempt_id, id_b);

    // Submitting superseded 2FA A fails closed with StaleAttempt and does NOT disturb B
    let verify_a_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt: attempt_a,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let res_a: ResponseEnvelope<SignInOutcomeDto> =
        decode_env(&registry.verify_second_factor(owner_id, 3, &verify_a_req, b"123456"))?;
    assert!(!res_a.ok);
    assert_eq!(
        res_a.error.map(|e| e.code),
        Some(BridgeErrorCode::StaleAttempt)
    );

    // Submitting 2FA B still commits cleanly with authoritative ID 202
    let verify_b_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt: attempt_b,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let res_b: ResponseEnvelope<SignInOutcomeDto> =
        decode_env(&registry.verify_second_factor(owner_id, 4, &verify_b_req, b"123456"))?;
    assert!(res_b.ok);
    assert!(res_b.committed);

    {
        let g = coordinator
            .state
            .lock()
            .map_err(|_| "coordinator mutex poisoned")?;
        assert_eq!(g.committed_attempts, vec![id_b]);
    }

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[test]
fn commit_uncertain_closes_active_session_and_enters_cleanup_pending()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = BridgeRegistry::new();
    let coordinator = SyntheticSecureCoordinator::new(300);
    coordinator.set_force_commit_uncertain(true)?;
    let (auth_resps, sess_resps) = two_factor_auth_responses()?;
    let owner_id = create_synthetic_bridge(
        &registry,
        Arc::new(ScriptedAuth::new(auth_resps, sess_resps)),
        Arc::new(ScriptedSession::empty()),
        coordinator.clone(),
        None,
    )?;

    let id_a = coordinator.authorize_sign_in_attempt()?;
    let req_a = serde_json::to_vec(&BeginSignInRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        store_attempt_id: id_a,
    })?;
    let begin_a: ResponseEnvelope<SignInOutcomeDto> = decode_env(&registry.begin_sign_in(
        owner_id,
        1,
        &req_a,
        b"synthetic@example.invalid",
        b"synthetic-pass",
    ))?;
    let attempt_a = match begin_a.data {
        Some(SignInOutcomeDto::SecondFactorRequired { attempt, .. }) => attempt,
        other => return Err(format!("expected 2FA A, got {other:?}").into()),
    };

    // save_atomic_for_attempt returns CommitUncertain -> STORAGE_COMMIT_UNCERTAIN + CleanupPending
    let verify_a_req = serde_json::to_vec(&VerifySecondFactorRequestDto {
        schema_version: DTO_SCHEMA_VERSION,
        attempt: attempt_a,
        method: VerificationMethodKindDto::TrustedDevice,
        phone_id: None,
    })?;
    let res_a: ResponseEnvelope<SignInOutcomeDto> =
        decode_env(&registry.verify_second_factor(owner_id, 2, &verify_a_req, b"123456"))?;
    assert!(!res_a.ok);
    assert!(!res_a.committed);
    assert_eq!(
        res_a.error.as_ref().map(|e| e.code),
        Some(BridgeErrorCode::StorageCommitUncertain)
    );

    // Active session is closed and bridge is in CleanupPending
    let status: ResponseEnvelope<SessionStatusDto> = decode_env(&registry.get_status(owner_id))?;
    assert!(status.ok);
    let summary = status.data.ok_or("missing status")?.summary;
    assert_eq!(summary.state, SessionStateKindDto::CleanupPending);
    assert!(!summary.has_auth_token);

    // Subsequent photos operation is blocked while CleanupPending
    let blocked: ResponseEnvelope<()> = decode_env(&registry.check_primary_zone(owner_id, 3))?;
    assert!(!blocked.ok);
    assert_eq!(
        blocked.error.map(|e| e.code),
        Some(BridgeErrorCode::CleanupPending)
    );

    // retry_cleanup() clears cleanup_pending and leaves CleanupPending state
    let cleaned: ResponseEnvelope<SessionStatusDto> =
        decode_env(&registry.retry_cleanup(owner_id))?;
    assert!(cleaned.ok);
    let cleaned_summary = cleaned.data.ok_or("missing cleaned status")?.summary;
    assert_ne!(cleaned_summary.state, SessionStateKindDto::CleanupPending);
    assert!(!cleaned_summary.has_auth_token);

    let _ = registry.close_bridge(owner_id);
    Ok(())
}

#[cfg(not(feature = "stage3-fixture"))]
#[test]
fn production_build_refuses_scoped_fixture_create_and_has_no_auth_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = BridgeRegistry::new();
    let req=br#"{"schemaVersion":2,"service":"PHOTOS","applicationId":"app.acloudroid.suite.photos","region":"GLOBAL"}"#;
    let envelope: ResponseEnvelope<()> = decode_env(&registry.create_production_bridge(
        req,
        SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
    ))?;
    assert_eq!(
        envelope.error.map(|e| e.code),
        Some(BridgeErrorCode::PolicyViolation)
    );
    Ok(())
}
