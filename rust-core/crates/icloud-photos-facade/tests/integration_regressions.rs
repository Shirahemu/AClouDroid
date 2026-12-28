//! Synthetic integration regressions for `icloud-photos-facade`.
//!
//! Exercises 2FA sign-in, `AuthOutcome`/`SessionSeed` handoff, cooperative cancellation,
//! concurrent revocation (`401`/`421`), concurrent logout & cleanup-pending recovery,
//! concurrent account switching, stale downloads & handle eviction, `CookieFree` CDN
//! isolation, endpoint rotation, flat-cookie limitation, and invalid endpoint/region rejection.
//!
//! Uses only synthetic local fixtures and injected scripted clients — zero live Apple calls,
//! zero real credentials, and zero raw cookies/headers/URLs exported across the facade boundary.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use icloud_auth::{
    AuthHeaderSnapshot, AuthHttpClient, AuthHttpFuture, AuthHttpResponse, AuthOutcome,
    SecondFactorChallenge,
};
use icloud_photos::{
    BoxFuture, ExpectedMediaKind, LibraryPageRequest, MediaChunkStream, MediaRequest, MediaSink,
    MediaSinkError, MediaSizeClass, MediaStreamResponse, PhotosError,
};
use icloud_photos_facade::{
    AccountPhotosFacade, CancellationToken, ErrorCode, FacadeError, FacadeLimits,
    FacadeMediaDownloadRequest, MediaHttpClient, MediaMagic, RecoveryReason, SecretPassword,
    SessionStateKind, SignInOutcome, VerificationMethod,
};
use icloud_policy::{RequestScope, validate};
use icloud_session::{
    CookieSet, Dsid, InMemorySessionStore, ServiceEndpoints, SessionHandle, SessionHttpClient,
    SessionHttpFuture, SessionHttpResponse, SessionSeed,
};
use icloud_transport::{AuthEndpoint, AuthRequest, Request, SecretValue, TransportError};
use icloud_types::Region;
use tokio::sync::{Notify, oneshot};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SYNTH_COOKIE_TOKEN: &str = "SYNTH-TOKEN-SECRET-DO-NOT-LEAK";
const SYNTH_COOKIE_TRUST: &str = "SYNTH-TRUST-SECRET-DO-NOT-LEAK";
const SYNTH_COOKIE_PCS: &str = "SYNTH-PCS-SECRET-DO-NOT-LEAK";
const SYNTH_SIGNED_THUMB_URL: &str =
    "https://cvws.icloud-content.com/B/SYNTH-SIGNED-TOKEN-SECRET/thumb.jpg?o=synthetic";
const SYNTH_SIGNED_ORIG_URL: &str =
    "https://cvws.icloud-content.com/B/SYNTH-ORIG-TOKEN-SECRET/orig.jpg?o=synthetic";
const SYNTH_JPEG_BYTES: &[u8] =
    b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00SYNTH-JPEG-BODY";

// -----------------------------------------------------------------------------
// Scripted test doubles (compile-time separated from production `Transport`)
// -----------------------------------------------------------------------------

type AuthAsyncResponder = Box<
    dyn FnOnce(
            AuthRequest,
        )
            -> Pin<Box<dyn Future<Output = Result<AuthHttpResponse, TransportError>> + Send>>
        + Send,
>;
type SessionAsyncResponder = Box<
    dyn FnOnce(
            Request,
        )
            -> Pin<Box<dyn Future<Output = Result<SessionHttpResponse, TransportError>> + Send>>
        + Send,
>;
type MediaAsyncResponder = Box<
    dyn FnOnce(
            MediaRequest,
        )
            -> Pin<Box<dyn Future<Output = Result<MediaStreamResponse, PhotosError>> + Send>>
        + Send,
>;

struct ScriptedAuthClient {
    auth_responders: Mutex<VecDeque<AuthAsyncResponder>>,
    session_responders: Mutex<VecDeque<SessionAsyncResponder>>,
}

impl ScriptedAuthClient {
    fn new(
        auth_responders: Vec<AuthAsyncResponder>,
        session_responders: Vec<SessionAsyncResponder>,
    ) -> Self {
        Self {
            auth_responders: Mutex::new(auth_responders.into()),
            session_responders: Mutex::new(session_responders.into()),
        }
    }

    fn empty() -> Self {
        Self::new(Vec::new(), Vec::new())
    }
}

impl AuthHttpClient for ScriptedAuthClient {
    fn send_auth<'a>(&'a self, request: AuthRequest) -> AuthHttpFuture<'a> {
        let responder = self
            .auth_responders
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front());
        Box::pin(async move {
            match responder {
                Some(f) => f(request).await,
                None => Err(TransportError::ProtocolError),
            }
        })
    }

    fn send_session<'a>(&'a self, request: Request) -> SessionHttpFuture<'a> {
        let responder = self
            .session_responders
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front());
        Box::pin(async move {
            match responder {
                Some(f) => f(request).await,
                None => Err(TransportError::ProtocolError),
            }
        })
    }
}

struct ScriptedSessionClient {
    urls: Mutex<Vec<String>>,
    responders: Mutex<VecDeque<SessionAsyncResponder>>,
}

impl ScriptedSessionClient {
    fn new(responders: Vec<SessionAsyncResponder>) -> Self {
        Self {
            urls: Mutex::new(Vec::new()),
            responders: Mutex::new(responders.into()),
        }
    }

    fn push(&self, responder: SessionAsyncResponder) {
        if let Ok(mut q) = self.responders.lock() {
            q.push_back(responder);
        }
    }

    fn recorded_urls(&self) -> Vec<String> {
        self.urls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl SessionHttpClient for ScriptedSessionClient {
    fn send<'a>(&'a self, request: Request) -> SessionHttpFuture<'a> {
        if let Ok(mut urls) = self.urls.lock() {
            urls.push(request.url().url().as_str().to_owned());
        }
        let responder = self.responders.lock().ok().and_then(|mut q| q.pop_front());
        Box::pin(async move {
            match responder {
                Some(f) => f(request).await,
                None => Err(TransportError::ProtocolError),
            }
        })
    }
}

struct ScriptedMediaClient {
    calls: AtomicUsize,
    responders: Mutex<VecDeque<MediaAsyncResponder>>,
}

impl ScriptedMediaClient {
    fn new(responders: Vec<MediaAsyncResponder>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            responders: Mutex::new(responders.into()),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl MediaHttpClient for ScriptedMediaClient {
    fn send_cookie_free_media(
        &self,
        req: MediaRequest,
    ) -> BoxFuture<'_, Result<MediaStreamResponse, PhotosError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // Every CDN request MUST be strictly CookieFree.
        assert_eq!(req.url.as_validated_url().scope(), RequestScope::CookieFree);
        let responder = self.responders.lock().ok().and_then(|mut q| q.pop_front());
        Box::pin(async move {
            match responder {
                Some(f) => f(req).await,
                None => Err(PhotosError::InvalidInput("no scripted media responder")),
            }
        })
    }
}

struct VecChunkStream {
    chunks: VecDeque<Bytes>,
}

impl VecChunkStream {
    fn new(chunks: Vec<Bytes>) -> Self {
        Self {
            chunks: chunks.into(),
        }
    }
}

impl MediaChunkStream for VecChunkStream {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, PhotosError>> {
        let next = self.chunks.pop_front();
        Box::pin(async move { Ok(next) })
    }
}

/// Chunk stream that yields `first_chunk`, notifies `after_first_sent`, waits for `release_second`,
/// and then yields `second_chunk`.
struct GatedChunkStream {
    first: Option<Bytes>,
    second: Option<Bytes>,
    after_first_sent: Arc<Notify>,
    release_second: Option<oneshot::Receiver<()>>,
}

impl MediaChunkStream for GatedChunkStream {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, PhotosError>> {
        if let Some(chunk) = self.first.take() {
            let notify = Arc::clone(&self.after_first_sent);
            return Box::pin(async move {
                notify.notify_one();
                Ok(Some(chunk))
            });
        }
        let release = self.release_second.take();
        let second = self.second.take();
        Box::pin(async move {
            if let Some(rx) = release {
                let _ = rx.await;
            }
            Ok(second)
        })
    }
}

/// Atomic test sink recording whether `commit` or `abort` was invoked.
struct RecordingSink {
    buf: Vec<u8>,
    committed: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
}

impl RecordingSink {
    fn new() -> (Self, Arc<AtomicBool>, Arc<AtomicBool>) {
        let committed = Arc::new(AtomicBool::new(false));
        let aborted = Arc::new(AtomicBool::new(false));
        (
            Self {
                buf: Vec::new(),
                committed: Arc::clone(&committed),
                aborted: Arc::clone(&aborted),
            },
            committed,
            aborted,
        )
    }
}

impl MediaSink for RecordingSink {
    type Output = Vec<u8>;

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), MediaSinkError> {
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    fn commit(self) -> Result<Self::Output, MediaSinkError> {
        self.committed.store(true, Ordering::SeqCst);
        Ok(self.buf)
    }

    fn abort(self) {
        self.aborted.store(true, Ordering::SeqCst);
    }
}

// -----------------------------------------------------------------------------
// Synthetic fixtures
// -----------------------------------------------------------------------------

fn make_cookies() -> Result<CookieSet, Box<dyn std::error::Error>> {
    let mut cookies = CookieSet::new();
    cookies.set("X-APPLE-WEBAUTH-TOKEN", SYNTH_COOKIE_TOKEN)?;
    cookies.set("X-APPLE-WEBAUTH-HSA-TRUST", SYNTH_COOKIE_TRUST)?;
    cookies.set("X-APPLE-WEBAUTH-PCS-CloudKit", SYNTH_COOKIE_PCS)?;
    Ok(cookies)
}

fn make_seed(
    region: Region,
    dsid: &str,
    ck_url: Option<&str>,
) -> Result<SessionSeed, Box<dyn std::error::Error>> {
    let ck_database = match ck_url {
        Some(raw) => Some(validate(raw, RequestScope::Session(region))?),
        None => None,
    };
    Ok(SessionSeed {
        region,
        dsid: Dsid::parse(dsid)?,
        endpoints: ServiceEndpoints {
            ck_database,
            ..ServiceEndpoints::default()
        },
        cookies: make_cookies()?,
        client_id: format!("synth-client-{dsid}"),
    })
}

fn synthetic_zones_list_body() -> Bytes {
    Bytes::from_static(
        br#"{
            "zones": [
                {
                    "zoneID": {"zoneName": "PrimarySync"},
                    "syncToken": "SYNTH-SYNC-TOKEN-1"
                }
            ]
        }"#,
    )
}

fn synthetic_library_page_body(asset_id: &str, master_id: &str) -> Bytes {
    let json = format!(
        r#"{{
            "records": [
                {{
                    "recordName": "{master_id}",
                    "recordType": "CPLMaster",
                    "fields": {{
                        "itemType": {{"value": "public.jpeg"}},
                        "filenameEnc": {{"value": "c3ludGguanBn"}},
                        "resOriginalWidth": {{"value": 4032}},
                        "resOriginalHeight": {{"value": 3024}},
                        "resJPEGThumbRes": {{
                            "value": {{
                                "size": 1024,
                                "downloadURL": "{SYNTH_SIGNED_THUMB_URL}"
                            }}
                        }},
                        "resOriginalRes": {{
                            "value": {{
                                "size": 8192,
                                "downloadURL": "{SYNTH_SIGNED_ORIG_URL}"
                            }}
                        }}
                    }}
                }},
                {{
                    "recordName": "{asset_id}",
                    "recordType": "CPLAsset",
                    "recordChangeTag": "tag-1",
                    "fields": {{
                        "masterRef": {{"value": {{"recordName": "{master_id}"}}}},
                        "assetDate": {{"value": 1700000000000}},
                        "addedDate": {{"value": 1700000001000}},
                        "isFavorite": {{"value": 1}},
                        "isHidden": {{"value": 0}},
                        "isDeleted": {{"value": 0}}
                    }}
                }}
            ],
            "continuationMarker": "SYNTH-CURSOR-2"
        }}"#
    );
    Bytes::from(json)
}

fn jpeg_media_response() -> MediaStreamResponse {
    MediaStreamResponse {
        status: 200,
        final_scope: RequestScope::CookieFree,
        content_type: Some("image/jpeg".to_owned()),
        content_length: Some(SYNTH_JPEG_BYTES.len() as u64),
        content_range: None,
        retry_after_secs: None,
        stream: Box::new(VecChunkStream::new(vec![Bytes::from_static(
            SYNTH_JPEG_BYTES,
        )])),
    }
}

// -----------------------------------------------------------------------------
// 1. 2FA sign-in -> SessionSeed -> SessionHandle -> Photos JSON + CookieFree CDN
// -----------------------------------------------------------------------------

#[tokio::test]
async fn end_to_end_2fa_connects_auth_session_and_photos_without_exporting_secrets() -> TestResult {
    // Base64("0123456789abcdef") = MDEyMzQ1Njc4OWFiY2RlZg==
    // Base64([0x12, 0xd6, 0x87]) = EtaH
    let init_body = r#"{"iteration":100,"salt":"MDEyMzQ1Njc4OWFiY2RlZg==","protocol":"s2k","b":"EtaH","c":"c-1"}"#;

    let auth_client = Arc::new(ScriptedAuthClient::new(
        vec![
            Box::new(move |req| {
                Box::pin(async move {
                    assert_eq!(req.endpoint(), AuthEndpoint::SignInInit);
                    Ok(AuthHttpResponse {
                        status: 200,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot::default(),
                        body: Bytes::from(init_body),
                    })
                })
            }),
            Box::new(|req| {
                Box::pin(async move {
                    assert_eq!(req.endpoint(), AuthEndpoint::SignInComplete);
                    Ok(AuthHttpResponse {
                        status: 409,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot {
                            scnt: Some(SecretValue::new("scnt-synth")?),
                            apple_id_session_id: Some(SecretValue::new("sid-synth")?),
                            ..AuthHeaderSnapshot::default()
                        },
                        body: Bytes::from_static(br#"{"authType":"hsa2"}"#),
                    })
                })
            }),
            Box::new(|req| {
                Box::pin(async move {
                    assert_eq!(req.endpoint(), AuthEndpoint::AuthOptions);
                    Ok(AuthHttpResponse {
                        status: 200,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot::default(),
                        body: Bytes::from_static(
                            br#"{
                                "phoneNumberVerification": {
                                    "trustedPhoneNumbers": [
                                        {"id": 7, "numberWithDialCode": "+1 *** 0100", "pushMode": "sms"}
                                    ]
                                },
                                "trustedDeviceCount": 1
                            }"#,
                        ),
                    })
                })
            }),
            Box::new(|req| {
                Box::pin(async move {
                    assert_eq!(req.endpoint(), AuthEndpoint::TriggerTrustedDevicePush);
                    Ok(AuthHttpResponse {
                        status: 202,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot::default(),
                        body: Bytes::new(),
                    })
                })
            }),
            Box::new(|req| {
                Box::pin(async move {
                    assert_eq!(req.endpoint(), AuthEndpoint::RequestSmsCode);
                    Ok(AuthHttpResponse {
                        status: 200,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot::default(),
                        body: Bytes::from_static(br#"{}"#),
                    })
                })
            }),
            Box::new(|req| {
                Box::pin(async move {
                    assert_eq!(req.endpoint(), AuthEndpoint::VerifySmsCode);
                    Ok(AuthHttpResponse {
                        status: 204,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot::default(),
                        body: Bytes::new(),
                    })
                })
            }),
            Box::new(|req| {
                Box::pin(async move {
                    assert_eq!(req.endpoint(), AuthEndpoint::TrustBrowser);
                    Ok(AuthHttpResponse {
                        status: 204,
                        final_scope: RequestScope::Auth,
                        auth_headers: AuthHeaderSnapshot {
                            apple_session_token: Some(SecretValue::new("ds-sess-tok")?),
                            apple_twosv_trust_token: Some(SecretValue::new("twosv-trust-tok")?),
                            ..AuthHeaderSnapshot::default()
                        },
                        body: Bytes::new(),
                    })
                })
            }),
        ],
        vec![Box::new(|req| {
            Box::pin(async move {
                assert_eq!(req.url().scope(), RequestScope::Session(Region::Global));
                assert!(
                    req.url()
                        .url()
                        .as_str()
                        .starts_with("https://setup.icloud.com/setup/ws/1/accountLogin")
                );
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: vec![
                        SecretValue::new(format!(
                            "X-APPLE-WEBAUTH-TOKEN={SYNTH_COOKIE_TOKEN}; Domain=.icloud.com; Path=/; Secure"
                        ))?,
                        SecretValue::new(format!(
                            "X-APPLE-WEBAUTH-HSA-TRUST={SYNTH_COOKIE_TRUST}; Domain=.icloud.com; Path=/; Secure"
                        ))?,
                        SecretValue::new(format!(
                            "X-APPLE-WEBAUTH-PCS-CloudKit={SYNTH_COOKIE_PCS}; Domain=.icloud.com; Path=/; Secure"
                        ))?,
                    ],
                    body: Bytes::from_static(
                        br#"{
                            "dsInfo": {"dsid": "9990001", "hsaVersion": 2},
                            "webservices": {
                                "ckdatabasews": {"url": "https://p42-ckdatabasews.icloud.com:443"}
                            }
                        }"#,
                    ),
                })
            })
        })],
    ));

    let session_client = Arc::new(ScriptedSessionClient::new(vec![Box::new(|req| {
        Box::pin(async move {
            assert_eq!(req.url().scope(), RequestScope::Session(Region::Global));
            assert!(req.url().url().as_str().contains("dsid=9990001"));
            assert!(req.url().url().as_str().contains("/records/query"));
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::Session(Region::Global),
                set_cookies: Vec::new(),
                body: synthetic_library_page_body("asset-1", "master-1"),
            })
        })
    })]));

    let media_client = Arc::new(ScriptedMediaClient::new(vec![Box::new(|_req| {
        Box::pin(async move { Ok(jpeg_media_response()) })
    })]));

    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let facade = AccountPhotosFacade::from_parts(
        Region::Global,
        auth_client,
        session,
        Arc::clone(&media_client),
        FacadeLimits::default(),
    )?;

    // Step 1: Begin sign-in -> 2FA required (no SMS auto-sent).
    let outcome = facade
        .begin_sign_in(
            "synth@icloud.com",
            SecretPassword::new("synth-password")?,
            CancellationToken::new(),
        )
        .await?;
    let challenge = match outcome {
        SignInOutcome::SecondFactorRequired(c) => c,
        other => return Err(format!("expected SecondFactorRequired, got {other:?}").into()),
    };
    assert_eq!(challenge.trusted_phones.len(), 1);
    assert_eq!(challenge.trusted_phones[0].id, 7);

    // Step 2: Explicitly request SMS on phone_id = 7, then verify 2FA code.
    let _ = facade.request_sms_code(7, CancellationToken::new()).await?;
    let authed = facade
        .verify_second_factor(
            "123456",
            VerificationMethod::Sms { phone_id: 7 },
            CancellationToken::new(),
        )
        .await?;
    let status = match authed {
        SignInOutcome::Authenticated(s) => s,
        other => return Err(format!("expected Authenticated, got {other:?}").into()),
    };
    assert_eq!(status.summary.state, SessionStateKind::Active);
    assert_eq!(status.summary.generation, 1);
    assert!(status.summary.has_ck_database_endpoint);

    // Step 3: Fetch library page through SessionHandle::execute_account_request.
    let page = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    assert_eq!(page.generation, 1);
    assert_eq!(page.photos.len(), 1);
    let thumb_handle = page.photos[0]
        .safe_thumbnail_handle()
        .ok_or("expected safe_thumbnail_handle")?;
    assert_eq!(thumb_handle.generation(), 1);

    // Privacy invariant: Debug output of facade, status, page, and handle MUST NOT leak
    // cookies, DSID, ckdatabasews URL, or signed CDN URLs/tokens.
    let debug_dump = format!("{facade:?} {status:?} {page:?} {thumb_handle:?}");
    for secret in [
        SYNTH_COOKIE_TOKEN,
        SYNTH_COOKIE_TRUST,
        SYNTH_COOKIE_PCS,
        "9990001",
        "p42-ckdatabasews.icloud.com",
        "SYNTH-SIGNED-TOKEN-SECRET",
        "SYNTH-ORIG-TOKEN-SECRET",
        "cvws.icloud-content.com",
    ] {
        assert!(
            !debug_dump.contains(secret),
            "Debug output leaked sensitive value: {secret}"
        );
    }

    // Step 4: Download media via opaque MediaHandle in strict CookieFree scope.
    let (sink, committed, aborted) = RecordingSink::new();
    let dl = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: thumb_handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            CancellationToken::new(),
            sink,
        )
        .await?;
    assert!(committed.load(Ordering::SeqCst));
    assert!(!aborted.load(Ordering::SeqCst));
    assert_eq!(dl.generation, 1);
    assert_eq!(dl.detected_magic, Some(MediaMagic::Jpeg));
    assert_eq!(dl.output, SYNTH_JPEG_BYTES);
    assert_eq!(media_client.call_count(), 1);

    // Direct AuthOutcome::NeedSecondFactor & RecoveryRequired pass-through check.
    let need_2fa =
        facade.accept_auth_outcome(AuthOutcome::NeedSecondFactor(SecondFactorChallenge {
            sms_only: true,
            trusted_phones: Vec::new(),
        }))?;
    assert!(matches!(need_2fa, SignInOutcome::SecondFactorRequired(_)));
    let recovery = facade.accept_auth_outcome(AuthOutcome::RecoveryRequired(
        RecoveryReason::InteractiveChallengeGate,
    ))?;
    assert_eq!(
        recovery,
        SignInOutcome::RecoveryRequired(RecoveryReason::InteractiveChallengeGate)
    );

    Ok(())
}

// -----------------------------------------------------------------------------
// 2. Cancellation regressions (start, in-flight JSON, in-flight CDN, pre-commit)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn cancellation_aborts_json_and_cdn_downloads_without_committing() -> TestResult {
    let json_started = Arc::new(Notify::new());
    let json_started_clone = Arc::clone(&json_started);

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        // 1. Library page to obtain a valid MediaHandle.
        Box::new(|_req| {
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_library_page_body("asset-c1", "master-c1"),
                })
            })
        }),
        // 2. Hanging JSON call cancelled mid-flight.
        Box::new(move |_req| {
            Box::pin(async move {
                json_started_clone.notify_one();
                std::future::pending::<Result<SessionHttpResponse, TransportError>>().await
            })
        }),
    ]));

    let chunk_sent = Arc::new(Notify::new());
    let chunk_sent_clone = Arc::clone(&chunk_sent);
    let (_release_tx, release_rx) = oneshot::channel::<()>();

    let media_client = Arc::new(ScriptedMediaClient::new(vec![
        // 1. Gated stream cancelled mid-stream.
        Box::new(move |_req| {
            Box::pin(async move {
                Ok(MediaStreamResponse {
                    status: 200,
                    final_scope: RequestScope::CookieFree,
                    content_type: Some("image/jpeg".to_owned()),
                    content_length: Some(SYNTH_JPEG_BYTES.len() as u64),
                    content_range: None,
                    retry_after_secs: None,
                    stream: Box::new(GatedChunkStream {
                        first: Some(Bytes::copy_from_slice(&SYNTH_JPEG_BYTES[..20])),
                        second: Some(Bytes::copy_from_slice(&SYNTH_JPEG_BYTES[20..])),
                        after_first_sent: chunk_sent_clone,
                        release_second: Some(release_rx),
                    }),
                })
            })
        }),
        // 2. Full stream where caller cancels right before commit.
        Box::new(|_req| Box::pin(async move { Ok(jpeg_media_response()) })),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let facade = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::clone(&media_client),
        FacadeLimits::default(),
    )?);

    let seed = make_seed(
        Region::Global,
        "9990010",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?;
    facade.establish_seed(seed)?;

    let page = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let handle = page.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing handle")?;

    // A. Pre-cancelled download makes zero CDN calls and aborts sink.
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let (sink0, committed0, aborted0) = RecordingSink::new();
    let err0 = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            pre_cancel,
            sink0,
        )
        .await
        .err();
    assert_eq!(err0, Some(FacadeError::Cancelled));
    assert!(!committed0.load(Ordering::SeqCst));
    assert!(aborted0.load(Ordering::SeqCst));
    assert_eq!(media_client.call_count(), 0);

    // B. Mid-flight JSON cancellation.
    let json_cancel = CancellationToken::new();
    let json_cancel_trigger = json_cancel.clone();
    let facade_json = Arc::clone(&facade);
    let json_task = tokio::spawn(async move { facade_json.check_primary_zone(json_cancel).await });
    json_started.notified().await;
    json_cancel_trigger.cancel();
    assert_eq!(json_task.await?, Err(FacadeError::Cancelled));

    // C. Mid-stream CDN cancellation aborts sink and never commits.
    let media_cancel = CancellationToken::new();
    let media_cancel_trigger = media_cancel.clone();
    let (sink1, committed1, aborted1) = RecordingSink::new();
    let facade_media = Arc::clone(&facade);
    let media_task = tokio::spawn(async move {
        facade_media
            .download_media(
                FacadeMediaDownloadRequest {
                    handle,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                media_cancel,
                sink1,
            )
            .await
    });
    chunk_sent.notified().await;
    media_cancel_trigger.cancel();
    assert_eq!(media_task.await?, Err(FacadeError::Cancelled));
    assert!(!committed1.load(Ordering::SeqCst));
    assert!(aborted1.load(Ordering::SeqCst));

    Ok(())
}

// -----------------------------------------------------------------------------
// 3. Concurrent revoke (401/421) cancels sibling JSON & CDN downloads
// -----------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_401_revoke_cancels_inflight_json_and_cdn_and_blocks_commit() -> TestResult {
    let sibling_json_started = Arc::new(Notify::new());
    let sibling_json_started_clone = Arc::clone(&sibling_json_started);
    let (release_sibling_tx, release_sibling_rx) = oneshot::channel::<()>();

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        // 1. Initial library page to mint a valid MediaHandle.
        Box::new(|_req| {
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_library_page_body("asset-r1", "master-r1"),
                })
            })
        }),
        // 2. In-flight JSON request that resolves with 200 AFTER concurrent 401 revocation.
        Box::new(move |_req| {
            Box::pin(async move {
                sibling_json_started_clone.notify_one();
                let _ = release_sibling_rx.await;
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_zones_list_body(),
                })
            })
        }),
        // 3. Concurrent JSON request that returns 401 (atomic session revocation).
        Box::new(|_req| {
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 401,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: Bytes::new(),
                })
            })
        }),
    ]));

    let chunk_sent = Arc::new(Notify::new());
    let chunk_sent_clone = Arc::clone(&chunk_sent);
    let (release_media_tx, release_media_rx) = oneshot::channel::<()>();

    let media_client = Arc::new(ScriptedMediaClient::new(vec![Box::new(move |_req| {
        Box::pin(async move {
            Ok(MediaStreamResponse {
                status: 200,
                final_scope: RequestScope::CookieFree,
                content_type: Some("image/jpeg".to_owned()),
                content_length: Some(SYNTH_JPEG_BYTES.len() as u64),
                content_range: None,
                retry_after_secs: None,
                stream: Box::new(GatedChunkStream {
                    first: Some(Bytes::copy_from_slice(&SYNTH_JPEG_BYTES[..16])),
                    second: Some(Bytes::copy_from_slice(&SYNTH_JPEG_BYTES[16..])),
                    after_first_sent: chunk_sent_clone,
                    release_second: Some(release_media_rx),
                }),
            })
        })
    })]));

    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let facade = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::clone(&media_client),
        FacadeLimits::default(),
    )?);

    facade.establish_seed(make_seed(
        Region::Global,
        "9990020",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;

    let page = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let handle = page.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing handle")?;

    // Start both a sibling JSON call and a CDN media download under gen 1.
    let facade_json = Arc::clone(&facade);
    let json_task = tokio::spawn(async move {
        facade_json
            .check_primary_zone(CancellationToken::new())
            .await
    });
    sibling_json_started.notified().await;

    let (sink, committed, aborted) = RecordingSink::new();
    let facade_media = Arc::clone(&facade);
    let media_task = tokio::spawn(async move {
        facade_media
            .download_media(
                FacadeMediaDownloadRequest {
                    handle,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await
    });
    chunk_sent.notified().await;

    // Trigger 401 revocation on a concurrent request.
    let revoke_err = facade
        .check_primary_zone(CancellationToken::new())
        .await
        .err();
    assert_eq!(revoke_err, Some(FacadeError::SessionExpired));
    assert_eq!(facade.status().summary.state, SessionStateKind::Expired);

    // Release delayed responses; neither stale JSON nor stale CDN download may commit/publish.
    let _ = release_sibling_tx.send(());
    let _ = release_media_tx.send(());

    let sibling_res = json_task.await?;
    assert!(matches!(
        sibling_res,
        Err(FacadeError::SessionInvalidated | FacadeError::SessionExpired)
    ));

    let media_res = media_task.await?;
    assert!(matches!(
        media_res,
        Err(FacadeError::SessionInvalidated | FacadeError::SessionExpired)
    ));
    assert!(!committed.load(Ordering::SeqCst));
    assert!(aborted.load(Ordering::SeqCst));

    // Subsequent download with the old handle fails closed with zero new CDN calls.
    let calls_before = media_client.call_count();
    let (sink2, committed2, aborted2) = RecordingSink::new();
    let stale_err = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            CancellationToken::new(),
            sink2,
        )
        .await
        .err();
    assert_eq!(stale_err, Some(FacadeError::SessionExpired));
    assert!(!committed2.load(Ordering::SeqCst));
    assert!(aborted2.load(Ordering::SeqCst));
    assert_eq!(media_client.call_count(), calls_before);

    Ok(())
}

// -----------------------------------------------------------------------------
// 4. Concurrent logout cancels in-flight work & blocks pre-commit atomic publish
// -----------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_logout_prevents_stale_json_and_pre_commit_cdn_publish_and_enforces_cleanup()
-> TestResult {
    let json_started = Arc::new(Notify::new());
    let json_started_clone = Arc::clone(&json_started);
    let (release_json_tx, release_json_rx) = oneshot::channel::<()>();

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        // 1. Initial library page for handle.
        Box::new(|_req| {
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_library_page_body("asset-l1", "master-l1"),
                })
            })
        }),
        // 2. Delayed JSON call racing with logout.
        Box::new(move |_req| {
            Box::pin(async move {
                json_started_clone.notify_one();
                let _ = release_json_rx.await;
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_zones_list_body(),
                })
            })
        }),
        // 3. Best-effort logout POST.
        Box::new(|_req| {
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: Bytes::new(),
                })
            })
        }),
    ]));

    let chunk_sent = Arc::new(Notify::new());
    let chunk_sent_clone = Arc::clone(&chunk_sent);
    let (release_media_tx, release_media_rx) = oneshot::channel::<()>();

    let media_client = Arc::new(ScriptedMediaClient::new(vec![Box::new(move |_req| {
        Box::pin(async move {
            Ok(MediaStreamResponse {
                status: 200,
                final_scope: RequestScope::CookieFree,
                content_type: Some("image/jpeg".to_owned()),
                content_length: Some(SYNTH_JPEG_BYTES.len() as u64),
                content_range: None,
                retry_after_secs: None,
                stream: Box::new(GatedChunkStream {
                    first: Some(Bytes::copy_from_slice(&SYNTH_JPEG_BYTES[..16])),
                    second: Some(Bytes::copy_from_slice(&SYNTH_JPEG_BYTES[16..])),
                    after_first_sent: chunk_sent_clone,
                    release_second: Some(release_media_rx),
                }),
            })
        })
    })]));

    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(
        Region::Global,
        Arc::clone(&session_client),
        Arc::clone(&store),
    )?;
    let facade = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::clone(&media_client),
        FacadeLimits::default(),
    )?);

    facade.establish_seed(make_seed(
        Region::Global,
        "9990030",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;

    let page = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let handle = page.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing handle")?;

    let facade_json = Arc::clone(&facade);
    let json_task = tokio::spawn(async move {
        facade_json
            .check_primary_zone(CancellationToken::new())
            .await
    });
    json_started.notified().await;

    let (sink, committed, aborted) = RecordingSink::new();
    let facade_media = Arc::clone(&facade);
    let media_task = tokio::spawn(async move {
        facade_media
            .download_media(
                FacadeMediaDownloadRequest {
                    handle,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await
    });
    chunk_sent.notified().await;

    // Simulate store cleanup failure on logout -> CleanupPending fail-closed.
    store.fail_next_cleanup();
    let logout_res = facade.logout(CancellationToken::new()).await;
    assert!(logout_res.is_err());
    assert_eq!(
        facade.status().summary.state,
        SessionStateKind::CleanupPending
    );

    let _ = release_json_tx.send(());
    let _ = release_media_tx.send(());

    assert_eq!(json_task.await?, Err(FacadeError::SessionInvalidated));
    assert_eq!(media_task.await?, Err(FacadeError::SessionInvalidated));
    assert!(!committed.load(Ordering::SeqCst));
    assert!(aborted.load(Ordering::SeqCst));

    // CleanupPending blocks new sign-in and Photos operations until retry_cleanup succeeds.
    assert_eq!(
        facade.check_primary_zone(CancellationToken::new()).await,
        Err(FacadeError::CleanupPending)
    );
    let cleaned = facade.retry_cleanup()?;
    assert_eq!(cleaned.summary.state, SessionStateKind::LoggedOut);

    Ok(())
}

// -----------------------------------------------------------------------------
// 5. Concurrent account switch (Account A -> Account B) & stale downloads
// -----------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_account_switch_cancels_account_a_and_isolates_account_b() -> TestResult {
    let a_json_started = Arc::new(Notify::new());
    let a_json_started_clone = Arc::clone(&a_json_started);
    let (release_a_json_tx, release_a_json_rx) = oneshot::channel::<()>();

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        // 1. Account A initial library page -> mints gen 1 MediaHandle.
        Box::new(|req| {
            Box::pin(async move {
                assert!(req.url().url().as_str().contains("dsid=9990001"));
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_library_page_body("asset-a1", "master-a1"),
                })
            })
        }),
        // 2. Account A in-flight JSON racing with account switch.
        Box::new(move |req| {
            Box::pin(async move {
                assert!(req.url().url().as_str().contains("dsid=9990001"));
                a_json_started_clone.notify_one();
                let _ = release_a_json_rx.await;
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_zones_list_body(),
                })
            })
        }),
        // 3. Account B library page -> mints gen 2 MediaHandle.
        Box::new(|req| {
            Box::pin(async move {
                assert!(req.url().url().as_str().contains("dsid=9990002"));
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_library_page_body("asset-b1", "master-b1"),
                })
            })
        }),
    ]));

    let chunk_sent = Arc::new(Notify::new());
    let chunk_sent_clone = Arc::clone(&chunk_sent);
    let (release_a_media_tx, release_a_media_rx) = oneshot::channel::<()>();

    let media_client = Arc::new(ScriptedMediaClient::new(vec![
        // 1. Account A gated CDN stream.
        Box::new(move |_req| {
            Box::pin(async move {
                Ok(MediaStreamResponse {
                    status: 200,
                    final_scope: RequestScope::CookieFree,
                    content_type: Some("image/jpeg".to_owned()),
                    content_length: Some(SYNTH_JPEG_BYTES.len() as u64),
                    content_range: None,
                    retry_after_secs: None,
                    stream: Box::new(GatedChunkStream {
                        first: Some(Bytes::copy_from_slice(&SYNTH_JPEG_BYTES[..16])),
                        second: Some(Bytes::copy_from_slice(&SYNTH_JPEG_BYTES[16..])),
                        after_first_sent: chunk_sent_clone,
                        release_second: Some(release_a_media_rx),
                    }),
                })
            })
        }),
        // 2. Account B valid CDN stream.
        Box::new(|_req| Box::pin(async move { Ok(jpeg_media_response()) })),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let facade = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::clone(&media_client),
        FacadeLimits::default(),
    )?);

    // Establish Account A (generation 1).
    let status_a = facade.establish_seed(make_seed(
        Region::Global,
        "9990001",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;
    assert_eq!(status_a.summary.generation, 1);

    let page_a = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let handle_a = page_a.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing Account A handle")?;
    assert_eq!(handle_a.generation(), 1);

    // Launch Account A in-flight JSON + CDN download.
    let facade_a_json = Arc::clone(&facade);
    let a_json_task = tokio::spawn(async move {
        facade_a_json
            .check_primary_zone(CancellationToken::new())
            .await
    });
    a_json_started.notified().await;

    let (sink_a, committed_a, aborted_a) = RecordingSink::new();
    let facade_a_media = Arc::clone(&facade);
    let a_media_task = tokio::spawn(async move {
        facade_a_media
            .download_media(
                FacadeMediaDownloadRequest {
                    handle: handle_a,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink_a,
            )
            .await
    });
    chunk_sent.notified().await;

    // Switch to Account B (generation 2).
    let status_b = facade.switch_account_with_seed(make_seed(
        Region::Global,
        "9990002",
        Some("https://p55-ckdatabasews.icloud.com"),
    )?)?;
    assert_eq!(status_b.summary.generation, 2);

    let _ = release_a_json_tx.send(());
    let _ = release_a_media_tx.send(());

    // Account A's stale JSON and CDN download MUST fail with SessionInvalidated and never commit.
    assert_eq!(a_json_task.await?, Err(FacadeError::SessionInvalidated));
    assert_eq!(a_media_task.await?, Err(FacadeError::SessionInvalidated));
    assert!(!committed_a.load(Ordering::SeqCst));
    assert!(aborted_a.load(Ordering::SeqCst));

    // Reusing Account A's MediaHandle under Account B MUST fail closed with zero CDN calls.
    let calls_before = media_client.call_count();
    let (sink_stale, committed_stale, aborted_stale) = RecordingSink::new();
    let stale_err = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: handle_a,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            CancellationToken::new(),
            sink_stale,
        )
        .await
        .err();
    assert_eq!(stale_err, Some(FacadeError::SessionInvalidated));
    assert!(!committed_stale.load(Ordering::SeqCst));
    assert!(aborted_stale.load(Ordering::SeqCst));
    assert_eq!(media_client.call_count(), calls_before);

    // Account B's own operations and CDN downloads succeed cleanly under generation 2.
    let page_b = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    assert_eq!(page_b.generation, 2);
    let handle_b = page_b.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing Account B handle")?;
    assert_eq!(handle_b.generation(), 2);

    let (sink_b, committed_b, aborted_b) = RecordingSink::new();
    let dl_b = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: handle_b,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            CancellationToken::new(),
            sink_b,
        )
        .await?;
    assert_eq!(dl_b.generation, 2);
    assert!(committed_b.load(Ordering::SeqCst));
    assert!(!aborted_b.load(Ordering::SeqCst));

    Ok(())
}

// -----------------------------------------------------------------------------
// 6. Stale downloads: pre-commit race, bounded handle eviction, CDN 403 refresh
// -----------------------------------------------------------------------------

#[tokio::test]
async fn stale_download_eviction_and_cdn_403_preserves_active_session() -> TestResult {
    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        Box::new(|_req| {
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_library_page_body("asset-e1", "master-e1"),
                })
            })
        }),
        Box::new(|_req| {
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_library_page_body("asset-e2", "master-e2"),
                })
            })
        }),
    ]));

    let media_client = Arc::new(ScriptedMediaClient::new(vec![
        // CDN 403 -> SignedUrlExpired (session stays Active!).
        Box::new(|_req| {
            Box::pin(async move {
                Ok(MediaStreamResponse {
                    status: 403,
                    final_scope: RequestScope::CookieFree,
                    content_type: None,
                    content_length: Some(0),
                    content_range: None,
                    retry_after_secs: None,
                    stream: Box::new(VecChunkStream::new(Vec::new())),
                })
            })
        }),
        // Full JPEG response where SessionHandle is directly switched right before sink commit.
        Box::new(|_req| Box::pin(async move { Ok(jpeg_media_response()) })),
    ]));

    // Tight max_media_handles = 2 so the second page (2 handles: thumb + orig) evicts page 1's handles.
    let limits = FacadeLimits {
        max_media_handles: 2,
        ..FacadeLimits::default()
    };
    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let session_clone = session.clone();
    let facade = AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::clone(&media_client),
        limits,
    )?;

    facade.establish_seed(make_seed(
        Region::Global,
        "9990040",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;

    let page1 = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let evicted_handle = page1.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing page1 handle")?;

    // Page 2 inserts 2 new handles, evicting page 1's handles from the bounded registry.
    let page2 = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let current_handle = page2.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing page2 handle")?;

    // Evicted handle fails closed with StaleMediaHandle and zero CDN calls.
    let (sink_evicted, committed_evicted, aborted_evicted) = RecordingSink::new();
    let err_evicted = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: evicted_handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            CancellationToken::new(),
            sink_evicted,
        )
        .await
        .err();
    assert_eq!(err_evicted, Some(FacadeError::StaleMediaHandle));
    assert!(err_evicted.is_some_and(FacadeError::should_refresh_media_handles));
    assert!(!committed_evicted.load(Ordering::SeqCst));
    assert!(aborted_evicted.load(Ordering::SeqCst));
    assert_eq!(media_client.call_count(), 0);

    // CDN 403 returns SignedUrlExpired WITHOUT revoking the active session.
    let (sink_403, committed_403, aborted_403) = RecordingSink::new();
    let err_403 = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: current_handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            CancellationToken::new(),
            sink_403,
        )
        .await
        .err();
    assert_eq!(
        err_403,
        Some(FacadeError::Photos(PhotosError::SignedUrlExpired {
            http_status: 403
        }))
    );
    assert!(err_403.is_some_and(FacadeError::should_refresh_media_handles));
    assert!(!committed_403.load(Ordering::SeqCst));
    assert!(aborted_403.load(Ordering::SeqCst));
    assert_eq!(facade.status().summary.state, SessionStateKind::Active);

    // Direct SessionHandle switch happening right before commit aborts atomic publish!
    // Trigger the switch from inside `write_chunk` on the single chunk so `download_media_to_sink`
    // finishes EOF and enters `BindingCheckedMediaSink::commit()`, proving commit() itself
    // re-verifies binding and aborts the inner sink without ever committing stale data.
    struct SwitchOnWriteSink {
        inner: RecordingSink,
        switch_action: Option<Box<dyn FnOnce() + Send>>,
    }

    impl MediaSink for SwitchOnWriteSink {
        type Output = Vec<u8>;

        fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), MediaSinkError> {
            self.inner.write_chunk(chunk)?;
            if let Some(action) = self.switch_action.take() {
                action();
            }
            Ok(())
        }

        fn commit(self) -> Result<Self::Output, MediaSinkError> {
            self.inner.commit()
        }

        fn abort(self) {
            self.inner.abort();
        }
    }

    let (inner_race, committed_race, aborted_race) = RecordingSink::new();
    let seed_b = make_seed(
        Region::Global,
        "9990041",
        Some("https://p55-ckdatabasews.icloud.com"),
    )?;
    let race_sink = SwitchOnWriteSink {
        inner: inner_race,
        switch_action: Some(Box::new(move || {
            let _ = session_clone.establish(seed_b);
        })),
    };

    let race_err = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: current_handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            CancellationToken::new(),
            race_sink,
        )
        .await
        .err();
    assert_eq!(race_err, Some(FacadeError::SessionInvalidated));
    assert!(!committed_race.load(Ordering::SeqCst));
    assert!(aborted_race.load(Ordering::SeqCst));

    Ok(())
}

// -----------------------------------------------------------------------------
// 7. Invalid endpoints, region mismatches, CookieFree JSON downgrade & rotation
// -----------------------------------------------------------------------------

#[tokio::test]
async fn invalid_endpoints_region_mismatch_and_downgraded_scope_fail_closed() -> TestResult {
    let session_client = Arc::new(ScriptedSessionClient::new(Vec::new()));
    let media_client = Arc::new(ScriptedMediaClient::new(Vec::new()));
    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;

    // A. Mismatched facade/session region fails closed in from_parts.
    assert_eq!(
        AccountPhotosFacade::from_parts(
            Region::MainlandChina,
            Arc::new(ScriptedAuthClient::empty()),
            session.clone(),
            Arc::clone(&media_client),
            FacadeLimits::default(),
        )
        .err(),
        Some(FacadeError::RegionMismatch)
    );

    let facade = AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::clone(&media_client),
        FacadeLimits::default(),
    )?;

    // B. Cross-region SessionSeed fails closed with RegionMismatch.
    let cn_seed = make_seed(
        Region::MainlandChina,
        "9990050",
        Some("https://p42-ckdatabasews.icloud.com.cn"),
    )?;
    assert_eq!(
        facade.establish_seed(cn_seed),
        Err(FacadeError::RegionMismatch)
    );
    assert_eq!(facade.status().summary.state, SessionStateKind::SignedOut);

    // C. Non-ckdatabasews endpoint (e.g. drivews or setup) fails closed with InvalidEndpoint.
    let drive_seed = make_seed(
        Region::Global,
        "9990051",
        Some("https://p42-drivews.icloud.com"),
    )?;
    assert_eq!(
        facade.establish_seed(drive_seed),
        Err(FacadeError::InvalidEndpoint)
    );
    assert_eq!(facade.status().summary.state, SessionStateKind::SignedOut);

    // D. ckdatabasews endpoint with non-root path fails closed with InvalidEndpoint.
    let path_seed = make_seed(
        Region::Global,
        "9990052",
        Some("https://p42-ckdatabasews.icloud.com/database/extra"),
    )?;
    assert_eq!(
        facade.establish_seed(path_seed),
        Err(FacadeError::InvalidEndpoint)
    );
    assert_eq!(facade.status().summary.state, SessionStateKind::SignedOut);

    // E. Missing ck_database endpoint allows session inspection but Photos ops fail closed
    //    with PhotosEndpointUnavailable and zero network calls.
    let no_photos_seed = make_seed(Region::Global, "9990053", None)?;
    let status_no_ck = facade.establish_seed(no_photos_seed)?;
    assert!(!status_no_ck.summary.has_ck_database_endpoint);
    assert_eq!(
        facade.check_primary_zone(CancellationToken::new()).await,
        Err(FacadeError::PhotosEndpointUnavailable)
    );
    assert!(session_client.recorded_urls().is_empty());

    // F. Valid ck_database established, then server downgrades JSON response to CookieFree ->
    //    rejected fail-closed with RegionMismatch / PolicyViolation.
    facade.establish_seed(make_seed(
        Region::Global,
        "9990054",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;
    session_client.push(Box::new(|_req| {
        Box::pin(async move {
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::CookieFree,
                set_cookies: Vec::new(),
                body: synthetic_zones_list_body(),
            })
        })
    }));
    let downgrade_err = facade
        .check_primary_zone(CancellationToken::new())
        .await
        .err();
    assert_eq!(downgrade_err, Some(FacadeError::RegionMismatch));
    assert_eq!(
        downgrade_err.map(FacadeError::code),
        Some(ErrorCode::AuthExpired)
    );

    // G. Refresh rotates ck_database endpoint (p42 -> p99) without bumping generation;
    //    next Photos call targets p99-ckdatabasews.icloud.com.
    let gen_before = facade.status().summary.generation;
    session_client.push(Box::new(|_req| {
        Box::pin(async move {
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::Session(Region::Global),
                set_cookies: Vec::new(),
                body: Bytes::from_static(
                    br#"{
                        "dsInfo": {"dsid": "9990054", "hsaVersion": 2},
                        "webservices": {
                            "ckdatabasews": {"url": "https://p99-ckdatabasews.icloud.com:443"}
                        }
                    }"#,
                ),
            })
        })
    }));
    let refreshed = facade.refresh_session(CancellationToken::new()).await?;
    assert_eq!(refreshed.summary.generation, gen_before);

    session_client.push(Box::new(|req| {
        Box::pin(async move {
            assert!(
                req.url()
                    .url()
                    .as_str()
                    .starts_with("https://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list")
            );
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::Session(Region::Global),
                set_cookies: Vec::new(),
                body: synthetic_zones_list_body(),
            })
        })
    }));
    let zone = facade.check_primary_zone(CancellationToken::new()).await?;
    assert_eq!(zone.zone_name, "PrimarySync");

    // H. Flat-cookie limitation regression: Set-Cookie with positive Max-Age fails closed
    //    under icloud-session's flat regional cookie-store rule without corrupting active state.
    session_client.push(Box::new(|_req| {
        Box::pin(async move {
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::Session(Region::Global),
                set_cookies: vec![SecretValue::new(
                    "X-APPLE-WEBAUTH-TOKEN=rotated; Domain=.icloud.com; Path=/; Secure; Max-Age=3600",
                )?],
                body: synthetic_zones_list_body(),
            })
        })
    }));
    let flat_err = facade
        .check_primary_zone(CancellationToken::new())
        .await
        .err();
    assert_eq!(
        flat_err,
        Some(FacadeError::Session(
            icloud_session::SessionError::MalformedCookie
        ))
    );
    // Session remains Active and uncorrupted after staged Set-Cookie rejection.
    assert_eq!(facade.status().summary.state, SessionStateKind::Active);

    Ok(())
}

// -----------------------------------------------------------------------------
// 8. Review #06: Deterministic TOCTOU regression between BindingCheckedMediaSink::commit
//    and concurrent logout / revoke (401) / account switch
// -----------------------------------------------------------------------------

/// Synchronous test sink that parks inside `commit()` right after `BindingCheckedMediaSink::commit`
/// has already passed `verify_binding_current()`, allowing a concurrent session transition
/// (`logout`, `401` revoke, or `switch_account_with_seed`) to race deterministically.
struct BarrierCommitSink {
    buf: Vec<u8>,
    entered_commit: Option<std::sync::mpsc::SyncSender<()>>,
    allow_publish: std::sync::mpsc::Receiver<()>,
    published: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
}

impl MediaSink for BarrierCommitSink {
    type Output = Vec<u8>;

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), MediaSinkError> {
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    fn commit(mut self) -> Result<Self::Output, MediaSinkError> {
        if let Some(tx) = self.entered_commit.take() {
            let _ = tx.send(());
        }
        // Park until the test harness releases publication (bounded timeout prevents test hangs).
        let _ = self
            .allow_publish
            .recv_timeout(std::time::Duration::from_secs(2));
        self.published.store(true, Ordering::SeqCst);
        Ok(self.buf)
    }

    fn abort(self) {
        self.aborted.store(true, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, Debug)]
enum ConcurrentTransitionKind {
    Logout,
    Revoke401,
    AccountSwitch,
}

async fn assert_commit_linearizable_with_transition(kind: ConcurrentTransitionKind) -> TestResult {
    let mut session_responders: Vec<SessionAsyncResponder> = vec![
        // 1. Initial library page to mint a valid MediaHandle.
        Box::new(|_req| {
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    set_cookies: Vec::new(),
                    body: synthetic_library_page_body("asset-toctou", "master-toctou"),
                })
            })
        }),
    ];

    match kind {
        ConcurrentTransitionKind::Logout => {
            session_responders.push(Box::new(|_req| {
                Box::pin(async move {
                    Ok(SessionHttpResponse {
                        status: 200,
                        final_scope: RequestScope::Session(Region::Global),
                        set_cookies: Vec::new(),
                        body: Bytes::new(),
                    })
                })
            }));
        }
        ConcurrentTransitionKind::Revoke401 => {
            session_responders.push(Box::new(|_req| {
                Box::pin(async move {
                    Ok(SessionHttpResponse {
                        status: 401,
                        final_scope: RequestScope::Session(Region::Global),
                        set_cookies: Vec::new(),
                        body: Bytes::new(),
                    })
                })
            }));
        }
        ConcurrentTransitionKind::AccountSwitch => {}
    }

    let session_client = Arc::new(ScriptedSessionClient::new(session_responders));
    let media_client = Arc::new(ScriptedMediaClient::new(vec![Box::new(|_req| {
        Box::pin(async move { Ok(jpeg_media_response()) })
    })]));

    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let facade = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::clone(&media_client),
        FacadeLimits::default(),
    )?);

    facade.establish_seed(make_seed(
        Region::Global,
        "9990060",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;

    let page = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let handle = page.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing handle")?;

    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let published = Arc::new(AtomicBool::new(false));
    let aborted = Arc::new(AtomicBool::new(false));

    let sink = BarrierCommitSink {
        buf: Vec::new(),
        entered_commit: Some(entered_tx),
        allow_publish: release_rx,
        published: Arc::clone(&published),
        aborted: Arc::clone(&aborted),
    };

    let facade_dl = Arc::clone(&facade);
    let dl_task = tokio::spawn(async move {
        facade_dl
            .download_media(
                FacadeMediaDownloadRequest {
                    handle,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await
    });

    // Wait deterministically until `BindingCheckedMediaSink::commit` has passed its
    // `verify_binding_current()` check and entered `inner.commit()`.
    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(std::time::Duration::from_secs(2)))
        .await??;

    // Launch the concurrent session transition while `inner.commit()` is parked before publish.
    let facade_tr = Arc::clone(&facade);
    let seed_b = make_seed(
        Region::Global,
        "9990061",
        Some("https://p55-ckdatabasews.icloud.com"),
    )?;
    let mut transition_task = tokio::spawn(async move {
        match kind {
            ConcurrentTransitionKind::Logout => {
                let _ = facade_tr.logout(CancellationToken::new()).await;
            }
            ConcurrentTransitionKind::Revoke401 => {
                let _ = facade_tr.check_primary_zone(CancellationToken::new()).await;
            }
            ConcurrentTransitionKind::AccountSwitch => {
                let _ = facade_tr.switch_account_with_seed(seed_b);
            }
        }
    });

    // Under a linearizable publication contract, the session transition MUST NOT complete
    // while `inner.commit()` is still mid-publication (otherwise `inner.commit()` publishes
    // a stale artifact AFTER logout/revoke/switch has already completed).
    let transition_finished_early =
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut transition_task)
            .await
            .is_ok();

    // Release the parked `inner.commit()` so both tasks can finish cleanly without hanging.
    let _ = release_tx.send(());
    let _ = dl_task.await?;
    if !transition_finished_early {
        transition_task.await?;
    }

    assert!(
        !transition_finished_early,
        "TOCTOU violation ({kind:?}): session transition completed while inner.commit() was still \
         in progress (published={}, aborted={})",
        published.load(Ordering::SeqCst),
        aborted.load(Ordering::SeqCst),
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_06_commit_must_be_atomic_with_logout_revoke_and_switch() -> TestResult {
    for kind in [
        ConcurrentTransitionKind::Logout,
        ConcurrentTransitionKind::Revoke401,
        ConcurrentTransitionKind::AccountSwitch,
    ] {
        assert_commit_linearizable_with_transition(kind).await?;
    }
    Ok(())
}
