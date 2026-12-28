//! Synthetic integration regressions for `icloud-photos-facade`.
//!
//! Covers:
//! - 2FA sign-in -> `SessionSeed` -> `SessionHandle` -> Photos JSON + `CookieFree` CDN
//! - PR #7 Req 1: Auth-attempt epoch & late auth/2FA vs logout, cancel, and new login
//! - PR #7 Req 2: Atomic session snapshot & parallel establish/restore/refresh/prepare + logout
//! - PR #7 Req 3: Concrete `BoundedMediaDestination` (`InMemory` / `StagedFile`), staging cleanup
//!   on cancel/invalidation, and generation-scoped post-logout boundary
//! - PR #7 Req 4: Pre-read `max_response_bytes`, typed `content_type` / `retry_after_secs` on
//!   `429`, and production `AccountPhotosFacade::new_with_transport` construction
//! - Cooperative cancellation, concurrent `401` revoke, concurrent logout + `CleanupPending`,
//!   concurrent account switch, stale downloads/eviction/CDN `403`, invalid endpoints/region,
//!   endpoint rotation, and flat-cookie limitation.

use std::collections::VecDeque;
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use icloud_auth::{AuthHeaderSnapshot, AuthHttpClient, AuthHttpFuture, AuthHttpResponse};
use icloud_photos::{
    BoxFuture, ExpectedMediaKind, LibraryPageRequest, MediaChunkStream, MediaRequest,
    MediaSizeClass, MediaStreamResponse, PhotosError,
};
use icloud_photos_facade::{
    AccountPhotosFacade, BoundedMediaDestination, CancellationToken, ErrorCode, FacadeError,
    FacadeLimits, FacadeMediaDownloadRequest, MediaHttpClient, MediaMagic, PhotosLimits,
    PublishedMedia, SecretPassword, SessionStateKind, SignInOutcome, VerificationMethod,
};
use icloud_policy::{RequestScope, validate};
use icloud_session::{
    CookieSet, Dsid, InMemorySessionStore, ServiceEndpoints, SessionHandle, SessionHttpClient,
    SessionHttpFuture, SessionHttpResponse, SessionSeed, SessionStore, SessionStoreError,
    StoredSessionRecord,
};
use icloud_transport::{
    AuthEndpoint, AuthRequest, Request, SecretValue, Transport, TransportConfig, TransportError,
};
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

// -----------------------------------------------------------------------------
// Synthetic fixtures
// -----------------------------------------------------------------------------

fn ok_session_resp(
    region: Region,
    set_cookies: Vec<SecretValue>,
    body: Bytes,
) -> SessionHttpResponse {
    SessionHttpResponse {
        status: 200,
        final_scope: RequestScope::Session(region),
        content_type: Some("application/json".to_owned()),
        retry_after_secs: None,
        set_cookies,
        body,
    }
}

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

fn temp_test_paths(label: &str) -> (PathBuf, PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "icloud-photos-facade-reg-{}-{label}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    let temp = dir.join("staged.tmp");
    let final_path = dir.join("published.jpg");
    let _ = fs::remove_file(&temp);
    let _ = fs::remove_file(&final_path);
    (dir, temp, final_path)
}

fn make_2fa_auth_responders_for_begin() -> Vec<AuthAsyncResponder> {
    let init_body = r#"{"iteration":100,"salt":"MDEyMzQ1Njc4OWFiY2RlZg==","protocol":"s2k","b":"EtaH","c":"c-1"}"#;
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
    ]
}

fn make_account_login_response(dsid: &str) -> Result<SessionHttpResponse, TransportError> {
    Ok(SessionHttpResponse {
        status: 200,
        final_scope: RequestScope::Session(Region::Global),
        content_type: Some("application/json".to_owned()),
        retry_after_secs: None,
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
        body: Bytes::from(format!(
            r#"{{
                "dsInfo": {{"dsid": "{dsid}", "hsaVersion": 2}},
                "webservices": {{
                    "ckdatabasews": {{"url": "https://p42-ckdatabasews.icloud.com:443"}}
                }}
            }}"#
        )),
    })
}

// -----------------------------------------------------------------------------
// 1. 2FA sign-in -> SessionSeed -> SessionHandle -> Photos JSON + CookieFree CDN
// -----------------------------------------------------------------------------

#[tokio::test]
async fn end_to_end_2fa_connects_auth_session_and_photos_without_exporting_secrets() -> TestResult {
    let mut auth_responders = make_2fa_auth_responders_for_begin();
    auth_responders.push(Box::new(|req| {
        Box::pin(async move {
            assert_eq!(req.endpoint(), AuthEndpoint::RequestSmsCode);
            Ok(AuthHttpResponse {
                status: 200,
                final_scope: RequestScope::Auth,
                auth_headers: AuthHeaderSnapshot::default(),
                body: Bytes::from_static(br#"{}"#),
            })
        })
    }));
    auth_responders.push(Box::new(|req| {
        Box::pin(async move {
            assert_eq!(req.endpoint(), AuthEndpoint::VerifySmsCode);
            Ok(AuthHttpResponse {
                status: 204,
                final_scope: RequestScope::Auth,
                auth_headers: AuthHeaderSnapshot::default(),
                body: Bytes::new(),
            })
        })
    }));
    auth_responders.push(Box::new(|req| {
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
    }));

    let auth_client = Arc::new(ScriptedAuthClient::new(
        auth_responders,
        vec![Box::new(|req| {
            Box::pin(async move {
                assert_eq!(req.url().scope(), RequestScope::Session(Region::Global));
                assert!(
                    req.url()
                        .url()
                        .as_str()
                        .starts_with("https://setup.icloud.com/setup/ws/1/accountLogin")
                );
                make_account_login_response("9990001")
            })
        })],
    ));

    let session_client = Arc::new(ScriptedSessionClient::new(vec![Box::new(|req| {
        Box::pin(async move {
            assert_eq!(req.url().scope(), RequestScope::Session(Region::Global));
            assert!(req.url().url().as_str().contains("dsid=9990001"));
            assert!(req.url().url().as_str().contains("/records/query"));
            Ok(ok_session_resp(
                Region::Global,
                Vec::new(),
                synthetic_library_page_body("asset-1", "master-1"),
            ))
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

    let outcome = facade
        .begin_sign_in(
            "synth@icloud.com",
            SecretPassword::new("synth-password")?,
            CancellationToken::new(),
        )
        .await?;
    let (attempt_id, challenge) = match outcome {
        SignInOutcome::SecondFactorRequired {
            attempt_id,
            challenge,
        } => (attempt_id, challenge),
        other => return Err(format!("expected SecondFactorRequired, got {other:?}").into()),
    };
    assert_eq!(challenge.trusted_phones.len(), 1);
    assert_eq!(challenge.trusted_phones[0].id, 7);

    let _ = facade
        .request_sms_code(attempt_id, 7, CancellationToken::new())
        .await?;
    let authed = facade
        .verify_second_factor(
            attempt_id,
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

    let page = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    assert_eq!(page.generation, 1);
    assert_eq!(page.photos.len(), 1);
    let thumb_handle = page.photos[0]
        .safe_thumbnail_handle()
        .ok_or("expected safe_thumbnail_handle")?;
    assert_eq!(thumb_handle.generation(), 1);

    // Privacy invariant: Debug output must never leak secrets.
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

    let dl = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: thumb_handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            BoundedMediaDestination::InMemory,
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(dl.generation, 1);
    assert_eq!(dl.detected_magic, Some(MediaMagic::Jpeg));
    assert_eq!(
        dl.media,
        PublishedMedia::Bytes(Bytes::from_static(SYNTH_JPEG_BYTES))
    );
    assert_eq!(media_client.call_count(), 1);

    Ok(())
}

// -----------------------------------------------------------------------------
// 2. PR #7 Req 1: Late auth/2FA vs logout, cancel_sign_in, and new login
// -----------------------------------------------------------------------------

#[tokio::test]
async fn late_auth_and_2fa_cannot_resurrect_after_logout_cancel_or_new_login() -> TestResult {
    // Part A: verify_second_factor racing with logout() must NOT resurrect session.
    let verify_started = Arc::new(Notify::new());
    let verify_started_c = Arc::clone(&verify_started);
    let (release_verify_tx, release_verify_rx) = oneshot::channel::<()>();

    let mut auth_responders = make_2fa_auth_responders_for_begin();
    auth_responders.push(Box::new(move |req| {
        Box::pin(async move {
            assert_eq!(req.endpoint(), AuthEndpoint::VerifyTrustedDeviceCode);
            verify_started_c.notify_one();
            let _ = release_verify_rx.await;
            Ok(AuthHttpResponse {
                status: 204,
                final_scope: RequestScope::Auth,
                auth_headers: AuthHeaderSnapshot::default(),
                body: Bytes::new(),
            })
        })
    }));
    auth_responders.push(Box::new(|_req| {
        Box::pin(async move {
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
    }));

    let auth_client = Arc::new(ScriptedAuthClient::new(
        auth_responders,
        vec![Box::new(|_req| {
            Box::pin(async move { make_account_login_response("9990101") })
        })],
    ));
    let session_client = Arc::new(ScriptedSessionClient::new(vec![Box::new(|_req| {
        Box::pin(async move { Ok(ok_session_resp(Region::Global, Vec::new(), Bytes::new())) })
    })]));
    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let facade = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        auth_client,
        session,
        Arc::new(ScriptedMediaClient::new(Vec::new())),
        FacadeLimits::default(),
    )?);

    // Begin 2FA attempt #1.
    let res = facade
        .begin_sign_in(
            "synth@icloud.com",
            SecretPassword::new("pw")?,
            CancellationToken::new(),
        )
        .await?;
    let attempt_id = match res {
        SignInOutcome::SecondFactorRequired { attempt_id, .. } => attempt_id,
        other => return Err(format!("expected SecondFactorRequired, got {other:?}").into()),
    };

    // Launch verify_second_factor; while in-flight, run logout().
    let f_verify = Arc::clone(&facade);
    let verify_task = tokio::spawn(async move {
        f_verify
            .verify_second_factor(
                attempt_id,
                "123456",
                VerificationMethod::TrustedDevice,
                CancellationToken::new(),
            )
            .await
    });
    verify_started.notified().await;

    facade.logout(CancellationToken::new()).await?;
    let _ = release_verify_tx.send(());

    assert_eq!(verify_task.await?, Err(FacadeError::Cancelled));
    assert_eq!(facade.status().summary.state, SessionStateKind::LoggedOut);

    // Part B: cancel_sign_in while begin_sign_in is holding auth_flow lock invalidates the
    // attempt so a subsequent verify_second_factor cannot reuse it with a fresh token, and a
    // newer login is unaffected by the old attempt's cancellation.
    let init_started = Arc::new(Notify::new());
    let init_started_c = Arc::clone(&init_started);
    let (release_init_tx, release_init_rx) = oneshot::channel::<()>();

    let mut auth2_responders: Vec<AuthAsyncResponder> = vec![Box::new(move |_req| {
        Box::pin(async move {
            init_started_c.notify_one();
            let _ = release_init_rx.await;
            Ok(AuthHttpResponse {
                status: 200,
                final_scope: RequestScope::Auth,
                auth_headers: AuthHeaderSnapshot::default(),
                body: Bytes::from_static(
                    br#"{"iteration":100,"salt":"MDEyMzQ1Njc4OWFiY2RlZg==","protocol":"s2k","b":"EtaH","c":"c-old"}"#,
                ),
            })
        })
    })];
    auth2_responders.extend(make_2fa_auth_responders_for_begin());

    let auth_client2 = Arc::new(ScriptedAuthClient::new(auth2_responders, Vec::new()));
    let store2 = Arc::new(InMemorySessionStore::new());
    let session2 = SessionHandle::new(
        Region::Global,
        Arc::new(ScriptedSessionClient::new(Vec::new())),
        store2,
    )?;
    let facade2 = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        auth_client2,
        session2,
        Arc::new(ScriptedMediaClient::new(Vec::new())),
        FacadeLimits::default(),
    )?);

    let f_old = Arc::clone(&facade2);
    let old_login_task = tokio::spawn(async move {
        f_old
            .begin_sign_in(
                "old@icloud.com",
                SecretPassword::new("pw-old")?,
                CancellationToken::new(),
            )
            .await
    });
    init_started.notified().await;

    // Cancel while auth_flow lock is busy, then start a brand-new login attempt.
    facade2.cancel_sign_in();
    let _ = release_init_tx.send(());
    assert_eq!(old_login_task.await?, Err(FacadeError::Cancelled));

    // Late verify_second_factor after cancel_sign_in MUST fail closed (no stale flow reuse).
    let stale_verify = facade2
        .verify_second_factor(
            attempt_id,
            "123456",
            VerificationMethod::TrustedDevice,
            CancellationToken::new(),
        )
        .await;
    assert!(stale_verify.is_err());

    // New login succeeds cleanly into SecondFactorRequired without being cleared by old attempt.
    let new_login = facade2
        .begin_sign_in(
            "new@icloud.com",
            SecretPassword::new("pw-new")?,
            CancellationToken::new(),
        )
        .await?;
    let new_attempt_id = match new_login {
        SignInOutcome::SecondFactorRequired { attempt_id, .. } => attempt_id,
        other => return Err(format!("expected SecondFactorRequired, got {other:?}").into()),
    };
    assert_ne!(new_attempt_id, attempt_id);
    // Submitting stale `attempt_id` against the new pending 2FA flow MUST fail closed.
    assert_eq!(
        facade2
            .verify_second_factor(
                attempt_id,
                "123456",
                VerificationMethod::TrustedDevice,
                CancellationToken::new(),
            )
            .await,
        Err(FacadeError::Cancelled)
    );
    assert!(facade2.status().auth_in_progress);

    Ok(())
}

// -----------------------------------------------------------------------------
// 3. PR #7 Req 2: Atomic snapshot & parallel establish/restore/refresh/prepare + logout
// -----------------------------------------------------------------------------

#[tokio::test]
async fn parallel_establish_restore_refresh_prepare_and_logout_preserve_atomic_snapshot()
-> TestResult {
    let refresh_started = Arc::new(Notify::new());
    let refresh_started_c = Arc::clone(&refresh_started);
    let (release_refresh_tx, release_refresh_rx) = oneshot::channel::<()>();

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        // 1. In-flight refresh for Account A (gen 1) that fails with 401 AFTER switch to B (gen 2).
        Box::new(move |_req| {
            Box::pin(async move {
                refresh_started_c.notify_one();
                let _ = release_refresh_rx.await;
                Ok(SessionHttpResponse {
                    status: 401,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: Vec::new(),
                    body: Bytes::new(),
                })
            })
        }),
        // 2. Photos query for Account B (gen 2): MUST carry BOTH dsid=9990202 AND clientId=synth-client-9990202.
        Box::new(|req| {
            Box::pin(async move {
                let url = req.url().url().as_str();
                assert!(url.contains("dsid=9990202"), "wrong dsid in {url}");
                assert!(
                    url.contains("clientId=synth-client-9990202"),
                    "mismatched client_id/binding in {url}"
                );
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_zones_list_body(),
                ))
            })
        }),
        // 3. Logout POST.
        Box::new(|_req| {
            Box::pin(async move { Ok(ok_session_resp(Region::Global, Vec::new(), Bytes::new())) })
        }),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let facade = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::new(ScriptedMediaClient::new(Vec::new())),
        FacadeLimits::default(),
    )?);

    // Establish Account A (gen 1).
    facade.establish_seed(make_seed(
        Region::Global,
        "9990201",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;

    // Start refresh_session on gen 1.
    let f_ref = Arc::clone(&facade);
    let refresh_task =
        tokio::spawn(async move { f_ref.refresh_session(CancellationToken::new()).await });
    refresh_started.notified().await;

    // Switch to Account B (gen 2) while gen 1 refresh is still in flight.
    let status_b = facade.switch_account_with_seed(make_seed(
        Region::Global,
        "9990202",
        Some("https://p55-ckdatabasews.icloud.com"),
    )?)?;
    assert_eq!(status_b.summary.generation, 2);

    // Release gen 1 refresh 401 -> MUST return SessionInvalidated and MUST NOT invalidate gen 2!
    let _ = release_refresh_tx.send(());
    assert_eq!(refresh_task.await?, Err(FacadeError::SessionInvalidated));
    assert_eq!(facade.status().summary.state, SessionStateKind::Active);
    assert_eq!(facade.status().summary.generation, 2);

    // Account B Photos operation succeeds with atomic (dsid=9990202, clientId=synth-client-9990202).
    let zone = facade.check_primary_zone(CancellationToken::new()).await?;
    assert_eq!(zone.zone_name, "PrimarySync");

    // Logout cleanly invalidates gen 2.
    facade.logout(CancellationToken::new()).await?;
    assert_eq!(facade.status().summary.state, SessionStateKind::LoggedOut);
    Ok(())
}

// -----------------------------------------------------------------------------
// 4. Cancellation & StagedFile staging cleanup regressions
// -----------------------------------------------------------------------------

#[tokio::test]
async fn cancellation_and_staged_file_cleanup_abort_without_publishing() -> TestResult {
    let json_started = Arc::new(Notify::new());
    let json_started_clone = Arc::clone(&json_started);

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        Box::new(|_req| {
            Box::pin(async move {
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_library_page_body("asset-c1", "master-c1"),
                ))
            })
        }),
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

    facade.establish_seed(make_seed(
        Region::Global,
        "9990010",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;

    let page = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let handle = page.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing handle")?;

    // A. Pre-cancelled download makes zero CDN calls and creates no temp file.
    let (dir, temp_path, final_path) = temp_test_paths("cancel");
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let err0 = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            BoundedMediaDestination::StagedFile {
                temp_path: temp_path.clone(),
                final_path: final_path.clone(),
            },
            pre_cancel,
        )
        .await
        .err();
    assert_eq!(err0, Some(FacadeError::Cancelled));
    assert!(!temp_path.exists());
    assert!(!final_path.exists());
    assert_eq!(media_client.call_count(), 0);

    // B. Mid-flight JSON cancellation.
    let json_cancel = CancellationToken::new();
    let json_cancel_trigger = json_cancel.clone();
    let facade_json = Arc::clone(&facade);
    let json_task = tokio::spawn(async move { facade_json.check_primary_zone(json_cancel).await });
    json_started.notified().await;
    json_cancel_trigger.cancel();
    assert_eq!(json_task.await?, Err(FacadeError::Cancelled));

    // C. Mid-stream CDN cancellation removes staged temp_path and never creates final_path.
    let media_cancel = CancellationToken::new();
    let media_cancel_trigger = media_cancel.clone();
    let facade_media = Arc::clone(&facade);
    let tp_c = temp_path.clone();
    let fp_c = final_path.clone();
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
                BoundedMediaDestination::StagedFile {
                    temp_path: tp_c,
                    final_path: fp_c,
                },
                media_cancel,
            )
            .await
    });
    chunk_sent.notified().await;
    media_cancel_trigger.cancel();
    assert_eq!(media_task.await?, Err(FacadeError::Cancelled));
    assert!(
        !temp_path.exists(),
        "staged temp_path must be removed on cancel"
    );
    assert!(!final_path.exists(), "final_path must not exist on cancel");

    // D. Successful StagedFile download atomically renames temp_path -> final_path and returns generation.
    let dl = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            BoundedMediaDestination::StagedFile {
                temp_path: temp_path.clone(),
                final_path: final_path.clone(),
            },
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(dl.generation, 1);
    assert_eq!(
        dl.media,
        PublishedMedia::File {
            path: final_path.clone()
        }
    );
    assert!(!temp_path.exists());
    assert_eq!(fs::read(&final_path)?, SYNTH_JPEG_BYTES);

    let _ = fs::remove_file(&final_path);
    let _ = fs::remove_dir(&dir);
    Ok(())
}

// -----------------------------------------------------------------------------
// 5. Concurrent revoke (401) cancels sibling JSON & CDN downloads
// -----------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_401_revoke_cancels_inflight_json_and_cdn_and_blocks_commit() -> TestResult {
    let sibling_json_started = Arc::new(Notify::new());
    let sibling_json_started_clone = Arc::clone(&sibling_json_started);
    let (release_sibling_tx, release_sibling_rx) = oneshot::channel::<()>();

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        Box::new(|_req| {
            Box::pin(async move {
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_library_page_body("asset-r1", "master-r1"),
                ))
            })
        }),
        Box::new(move |_req| {
            Box::pin(async move {
                sibling_json_started_clone.notify_one();
                let _ = release_sibling_rx.await;
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_zones_list_body(),
                ))
            })
        }),
        Box::new(|_req| {
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 401,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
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

    let facade_json = Arc::clone(&facade);
    let json_task = tokio::spawn(async move {
        facade_json
            .check_primary_zone(CancellationToken::new())
            .await
    });
    sibling_json_started.notified().await;

    let (dir, temp_path, final_path) = temp_test_paths("revoke");
    let tp_c = temp_path.clone();
    let fp_c = final_path.clone();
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
                BoundedMediaDestination::StagedFile {
                    temp_path: tp_c,
                    final_path: fp_c,
                },
                CancellationToken::new(),
            )
            .await
    });
    chunk_sent.notified().await;

    let revoke_err = facade
        .check_primary_zone(CancellationToken::new())
        .await
        .err();
    assert_eq!(revoke_err, Some(FacadeError::SessionExpired));
    assert_eq!(facade.status().summary.state, SessionStateKind::Expired);

    let _ = release_sibling_tx.send(());
    let _ = release_media_tx.send(());

    assert!(matches!(
        json_task.await?,
        Err(FacadeError::SessionInvalidated | FacadeError::SessionExpired)
    ));
    assert!(matches!(
        media_task.await?,
        Err(FacadeError::SessionInvalidated | FacadeError::SessionExpired)
    ));
    assert!(!temp_path.exists());
    assert!(!final_path.exists());

    // Old handle fails closed with zero new CDN calls.
    let calls_before = media_client.call_count();
    let stale_err = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            BoundedMediaDestination::InMemory,
            CancellationToken::new(),
        )
        .await
        .err();
    assert_eq!(stale_err, Some(FacadeError::SessionExpired));
    assert_eq!(media_client.call_count(), calls_before);

    let _ = fs::remove_dir(&dir);
    Ok(())
}

// -----------------------------------------------------------------------------
// 6. Concurrent logout cancels in-flight work & enforces CleanupPending
// -----------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_logout_prevents_stale_json_and_cdn_publish_and_enforces_cleanup() -> TestResult
{
    let json_started = Arc::new(Notify::new());
    let json_started_clone = Arc::clone(&json_started);
    let (release_json_tx, release_json_rx) = oneshot::channel::<()>();

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        Box::new(|_req| {
            Box::pin(async move {
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_library_page_body("asset-l1", "master-l1"),
                ))
            })
        }),
        Box::new(move |_req| {
            Box::pin(async move {
                json_started_clone.notify_one();
                let _ = release_json_rx.await;
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_zones_list_body(),
                ))
            })
        }),
        Box::new(|_req| {
            Box::pin(async move { Ok(ok_session_resp(Region::Global, Vec::new(), Bytes::new())) })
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

    let (dir, temp_path, final_path) = temp_test_paths("logout");
    let tp_c = temp_path.clone();
    let fp_c = final_path.clone();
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
                BoundedMediaDestination::StagedFile {
                    temp_path: tp_c,
                    final_path: fp_c,
                },
                CancellationToken::new(),
            )
            .await
    });
    chunk_sent.notified().await;

    store.fail_next_cleanup();
    assert!(facade.logout(CancellationToken::new()).await.is_err());
    assert_eq!(
        facade.status().summary.state,
        SessionStateKind::CleanupPending
    );

    let _ = release_json_tx.send(());
    let _ = release_media_tx.send(());

    assert_eq!(json_task.await?, Err(FacadeError::SessionInvalidated));
    assert_eq!(media_task.await?, Err(FacadeError::SessionInvalidated));
    assert!(!temp_path.exists());
    assert!(!final_path.exists());

    assert_eq!(
        facade.check_primary_zone(CancellationToken::new()).await,
        Err(FacadeError::CleanupPending)
    );
    let cleaned = facade.retry_cleanup()?;
    assert_eq!(cleaned.summary.state, SessionStateKind::LoggedOut);

    let _ = fs::remove_dir(&dir);
    Ok(())
}

// -----------------------------------------------------------------------------
// 7. Concurrent account switch (Account A -> Account B) & stale downloads
// -----------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_account_switch_cancels_account_a_and_isolates_account_b() -> TestResult {
    let a_json_started = Arc::new(Notify::new());
    let a_json_started_clone = Arc::clone(&a_json_started);
    let (release_a_json_tx, release_a_json_rx) = oneshot::channel::<()>();

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        Box::new(|req| {
            Box::pin(async move {
                assert!(req.url().url().as_str().contains("dsid=9990001"));
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_library_page_body("asset-a1", "master-a1"),
                ))
            })
        }),
        Box::new(move |req| {
            Box::pin(async move {
                assert!(req.url().url().as_str().contains("dsid=9990001"));
                a_json_started_clone.notify_one();
                let _ = release_a_json_rx.await;
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_zones_list_body(),
                ))
            })
        }),
        Box::new(|req| {
            Box::pin(async move {
                assert!(req.url().url().as_str().contains("dsid=9990002"));
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_library_page_body("asset-b1", "master-b1"),
                ))
            })
        }),
    ]));

    let chunk_sent = Arc::new(Notify::new());
    let chunk_sent_clone = Arc::clone(&chunk_sent);
    let (release_a_media_tx, release_a_media_rx) = oneshot::channel::<()>();

    let media_client = Arc::new(ScriptedMediaClient::new(vec![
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

    let facade_a_json = Arc::clone(&facade);
    let a_json_task = tokio::spawn(async move {
        facade_a_json
            .check_primary_zone(CancellationToken::new())
            .await
    });
    a_json_started.notified().await;

    let (dir, temp_a, final_a) = temp_test_paths("switch");
    let tp_c = temp_a.clone();
    let fp_c = final_a.clone();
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
                BoundedMediaDestination::StagedFile {
                    temp_path: tp_c,
                    final_path: fp_c,
                },
                CancellationToken::new(),
            )
            .await
    });
    chunk_sent.notified().await;

    let status_b = facade.switch_account_with_seed(make_seed(
        Region::Global,
        "9990002",
        Some("https://p55-ckdatabasews.icloud.com"),
    )?)?;
    assert_eq!(status_b.summary.generation, 2);

    let _ = release_a_json_tx.send(());
    let _ = release_a_media_tx.send(());

    assert_eq!(a_json_task.await?, Err(FacadeError::SessionInvalidated));
    assert_eq!(a_media_task.await?, Err(FacadeError::SessionInvalidated));
    assert!(!temp_a.exists());
    assert!(!final_a.exists());

    // Account A's MediaHandle is rejected under Account B with zero CDN calls.
    let calls_before = media_client.call_count();
    let stale_err = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: handle_a,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            BoundedMediaDestination::InMemory,
            CancellationToken::new(),
        )
        .await
        .err();
    assert_eq!(stale_err, Some(FacadeError::SessionInvalidated));
    assert_eq!(media_client.call_count(), calls_before);

    // Account B succeeds cleanly under generation 2.
    let page_b = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    assert_eq!(page_b.generation, 2);
    let handle_b = page_b.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing Account B handle")?;
    let dl_b = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: handle_b,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            BoundedMediaDestination::InMemory,
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(dl_b.generation, 2);

    let _ = fs::remove_dir(&dir);
    Ok(())
}

// -----------------------------------------------------------------------------
// 8. PR #7 Req 4: Production adapter construction, pre-read limit, typed 429 retry_after
// -----------------------------------------------------------------------------

#[tokio::test]
async fn production_adapter_pre_read_limit_and_typed_rate_limit_metadata() -> TestResult {
    // Verify production constructor wires Transport + SessionStore cleanly with read-only limits.
    let transport = Arc::new(Transport::new(TransportConfig::default())?);
    let prod_store = Arc::new(InMemorySessionStore::new());
    let prod_facade = AccountPhotosFacade::new_with_transport(
        Region::Global,
        transport,
        prod_store,
        FacadeLimits::default(),
    )?;
    assert_eq!(
        prod_facade.status().summary.state,
        SessionStateKind::SignedOut
    );

    // Verify pre-read max_response_bytes is attached to Request BEFORE reading body,
    // and typed content_type + retry_after_secs propagate on 429 without revoking session.
    let custom_limits = FacadeLimits {
        photos: PhotosLimits {
            max_api_response_bytes: 2048,
            ..PhotosLimits::default()
        },
        ..FacadeLimits::default()
    };

    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        // 1. 429 RateLimited with Retry-After: 45s and Content-Type: application/json.
        Box::new(|req| {
            Box::pin(async move {
                let dbg = format!("{req:?}");
                assert!(
                    dbg.contains("2048"),
                    "expected pre-read max_response_bytes=2048 on Request, got {dbg}"
                );
                Ok(SessionHttpResponse {
                    status: 429,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: Some("application/json".to_owned()),
                    retry_after_secs: Some(45),
                    set_cookies: Vec::new(),
                    body: Bytes::from_static(br#"{"serverErrorCode":"THROTTLED"}"#),
                })
            })
        }),
        // 2. Oversized response rejected by transport BEFORE buffering full body.
        Box::new(|req| {
            Box::pin(async move {
                let dbg = format!("{req:?}");
                assert!(dbg.contains("2048"));
                Err(TransportError::ResponseTooLarge)
            })
        }),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let facade = AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::new(ScriptedMediaClient::new(Vec::new())),
        custom_limits,
    )?;

    facade.establish_seed(make_seed(
        Region::Global,
        "9990070",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;

    let err_429 = facade
        .check_primary_zone(CancellationToken::new())
        .await
        .err();
    assert_eq!(
        err_429,
        Some(FacadeError::Photos(PhotosError::RateLimited {
            http_status: 429,
            retry_after_secs: Some(45),
        }))
    );
    // 429 MUST NOT revoke the active session.
    assert_eq!(facade.status().summary.state, SessionStateKind::Active);

    let err_large = facade
        .check_primary_zone(CancellationToken::new())
        .await
        .err();
    assert_eq!(
        err_large,
        Some(FacadeError::Transport(TransportError::ResponseTooLarge))
    );
    assert_eq!(facade.status().summary.state, SessionStateKind::Active);

    Ok(())
}

// -----------------------------------------------------------------------------
// 9. Stale downloads (eviction + CDN 403), invalid endpoints, region & flat cookies
// -----------------------------------------------------------------------------

#[tokio::test]
async fn stale_eviction_cdn_403_invalid_endpoints_region_rotation_and_flat_cookies() -> TestResult {
    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        Box::new(|_req| {
            Box::pin(async move {
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_library_page_body("asset-e1", "master-e1"),
                ))
            })
        }),
        Box::new(|_req| {
            Box::pin(async move {
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_library_page_body("asset-e2", "master-e2"),
                ))
            })
        }),
    ]));

    let media_client = Arc::new(ScriptedMediaClient::new(vec![Box::new(|_req| {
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
    })]));

    let limits = FacadeLimits {
        max_media_handles: 2,
        ..FacadeLimits::default()
    };
    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;

    // Mismatched facade/session region fails closed in from_parts.
    assert_eq!(
        AccountPhotosFacade::from_parts(
            Region::MainlandChina,
            Arc::new(ScriptedAuthClient::empty()),
            session.clone(),
            Arc::clone(&media_client),
            limits,
        )
        .err(),
        Some(FacadeError::RegionMismatch)
    );

    let facade = AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::clone(&media_client),
        limits,
    )?;

    // Cross-region seed, non-ckdatabasews host, and path-bearing endpoint all fail closed.
    assert_eq!(
        facade.establish_seed(make_seed(
            Region::MainlandChina,
            "9990050",
            Some("https://p42-ckdatabasews.icloud.com.cn"),
        )?),
        Err(FacadeError::RegionMismatch)
    );
    assert_eq!(
        facade.establish_seed(make_seed(
            Region::Global,
            "9990051",
            Some("https://p42-drivews.icloud.com"),
        )?),
        Err(FacadeError::InvalidEndpoint)
    );
    assert_eq!(
        facade.establish_seed(make_seed(
            Region::Global,
            "9990052",
            Some("https://p42-ckdatabasews.icloud.com/database/extra"),
        )?),
        Err(FacadeError::InvalidEndpoint)
    );

    // Missing ck_database fails closed with PhotosEndpointUnavailable and zero network calls.
    facade.establish_seed(make_seed(Region::Global, "9990053", None)?)?;
    assert_eq!(
        facade.check_primary_zone(CancellationToken::new()).await,
        Err(FacadeError::PhotosEndpointUnavailable)
    );
    assert!(session_client.recorded_urls().is_empty());

    // Valid session: test handle eviction + CDN 403 preserving Active session.
    facade.establish_seed(make_seed(
        Region::Global,
        "9990054",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;
    let page1 = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let evicted = page1.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing page1 handle")?;
    let page2 = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let current = page2.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing page2 handle")?;

    assert_eq!(
        facade
            .download_media(
                FacadeMediaDownloadRequest {
                    handle: evicted,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                BoundedMediaDestination::InMemory,
                CancellationToken::new(),
            )
            .await
            .err(),
        Some(FacadeError::StaleMediaHandle)
    );
    assert_eq!(media_client.call_count(), 0);

    let err_403 = facade
        .download_media(
            FacadeMediaDownloadRequest {
                handle: current,
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            BoundedMediaDestination::InMemory,
            CancellationToken::new(),
        )
        .await
        .err();
    assert_eq!(
        err_403,
        Some(FacadeError::Photos(PhotosError::SignedUrlExpired {
            http_status: 403
        }))
    );
    assert_eq!(facade.status().summary.state, SessionStateKind::Active);

    // CookieFree downgrade on JSON response fails closed.
    session_client.push(Box::new(|_req| {
        Box::pin(async move {
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::CookieFree,
                content_type: None,
                retry_after_secs: None,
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

    // Refresh rotates ck_database endpoint without bumping generation.
    let gen_before = facade.status().summary.generation;
    session_client.push(Box::new(|_req| {
        Box::pin(async move {
            Ok(ok_session_resp(
                Region::Global,
                Vec::new(),
                Bytes::from_static(
                    br#"{
                        "dsInfo": {"dsid": "9990054", "hsaVersion": 2},
                        "webservices": {
                            "ckdatabasews": {"url": "https://p99-ckdatabasews.icloud.com:443"}
                        }
                    }"#,
                ),
            ))
        })
    }));
    assert_eq!(
        facade
            .refresh_session(CancellationToken::new())
            .await?
            .summary
            .generation,
        gen_before
    );

    session_client.push(Box::new(|req| {
        Box::pin(async move {
            assert!(
                req.url()
                    .url()
                    .as_str()
                    .starts_with("https://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list")
            );
            Ok(ok_session_resp(
                Region::Global,
                Vec::new(),
                synthetic_zones_list_body(),
            ))
        })
    }));
    assert_eq!(
        facade
            .check_primary_zone(CancellationToken::new())
            .await?
            .zone_name,
        "PrimarySync"
    );

    // Flat-cookie limitation: positive Max-Age fails closed without corrupting Active session.
    session_client.push(Box::new(|_req| {
        Box::pin(async move {
            Ok(ok_session_resp(
                Region::Global,
                vec![SecretValue::new(
                    "X-APPLE-WEBAUTH-TOKEN=rotated; Domain=.icloud.com; Path=/; Secure; Max-Age=3600",
                )?],
                synthetic_zones_list_body(),
            ))
        })
    }));
    assert_eq!(
        facade
            .check_primary_zone(CancellationToken::new())
            .await
            .err(),
        Some(FacadeError::Session(
            icloud_session::SessionError::MalformedCookie
        ))
    );
    assert_eq!(facade.status().summary.state, SessionStateKind::Active);

    Ok(())
}

// -----------------------------------------------------------------------------
// 10. PR #7 Addendum: WriteFailed preserves Active vs CommitUncertain fails closed
// -----------------------------------------------------------------------------

#[tokio::test]
async fn commit_uncertain_invalidates_active_and_cancels_cdn_while_write_failed_preserves_active()
-> TestResult {
    let session_client = Arc::new(ScriptedSessionClient::new(vec![
        // 1. Library page for Account A -> mints valid MediaHandle.
        Box::new(|_req| {
            Box::pin(async move {
                Ok(ok_session_resp(
                    Region::Global,
                    Vec::new(),
                    synthetic_library_page_body("asset-u1", "master-u1"),
                ))
            })
        }),
        // 2. JSON response with rotated cookie that triggers CommitUncertain in store.
        Box::new(|_req| {
            Box::pin(async move {
                Ok(ok_session_resp(
                    Region::Global,
                    vec![SecretValue::new(
                        "X-APPLE-WEBAUTH-TOKEN=tok-rot-uncertain; Domain=.icloud.com; Path=/; Secure",
                    )?],
                    synthetic_zones_list_body(),
                ))
            })
        }),
    ]));

    let chunk_sent = Arc::new(Notify::new());
    let chunk_sent_c = Arc::clone(&chunk_sent);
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
                    after_first_sent: chunk_sent_c,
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

    // Establish Account A (gen 1) and obtain a valid handle.
    facade.establish_seed(make_seed(
        Region::Global,
        "9990080",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;
    let page = facade
        .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
        .await?;
    let handle = page.photos[0]
        .safe_thumbnail_handle()
        .ok_or("missing handle")?;

    // A. Known-no-commit WriteFailed on account switch preserves Active Account A & handles!
    store.fail_next_save();
    assert_eq!(
        facade.switch_account_with_seed(make_seed(
            Region::Global,
            "9990081",
            Some("https://p55-ckdatabasews.icloud.com"),
        )?),
        Err(FacadeError::Session(icloud_session::SessionError::Storage(
            icloud_session::SessionStoreError::WriteFailed
        )))
    );
    assert_eq!(facade.status().summary.state, SessionStateKind::Active);
    assert_eq!(facade.status().summary.generation, 1);

    // B. Start an in-flight CDN StagedFile download using Account A's handle (still valid!).
    let (dir, temp_path, final_path) = temp_test_paths("uncertain");
    let tp_c = temp_path.clone();
    let fp_c = final_path.clone();
    let f_media = Arc::clone(&facade);
    let media_task = tokio::spawn(async move {
        f_media
            .download_media(
                FacadeMediaDownloadRequest {
                    handle,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                BoundedMediaDestination::StagedFile {
                    temp_path: tp_c,
                    final_path: fp_c,
                },
                CancellationToken::new(),
            )
            .await
    });
    chunk_sent.notified().await;

    // C. Trigger CommitUncertain on JSON cookie rotation:
    //    - Must return structured CommitUncertain (NOT publish ZoneStatus DTO)
    //    - Must immediately transition to CleanupPending
    //    - Must cancel in-flight CDN download & clean up temp_path without creating final_path
    store.fail_next_save_uncertain();
    assert_eq!(
        facade.check_primary_zone(CancellationToken::new()).await,
        Err(FacadeError::Session(icloud_session::SessionError::Storage(
            icloud_session::SessionStoreError::CommitUncertain
        )))
    );
    assert_eq!(
        facade.status().summary.state,
        SessionStateKind::CleanupPending
    );

    let _ = release_media_tx.send(());
    assert!(matches!(
        media_task.await?,
        Err(FacadeError::SessionInvalidated | FacadeError::CleanupPending)
    ));
    assert!(!temp_path.exists());
    assert!(!final_path.exists());

    // Blocked until retry_cleanup succeeds; then fresh establish_seed works cleanly.
    assert_eq!(
        facade.establish_seed(make_seed(
            Region::Global,
            "9990082",
            Some("https://p42-ckdatabasews.icloud.com"),
        )?),
        Err(FacadeError::CleanupPending)
    );
    let cleaned = facade.retry_cleanup()?;
    assert_eq!(cleaned.summary.state, SessionStateKind::LoggedOut);
    let fresh = facade.establish_seed(make_seed(
        Region::Global,
        "9990082",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;
    assert_eq!(fresh.summary.state, SessionStateKind::Active);

    let _ = fs::remove_dir(&dir);
    Ok(())
}

// -----------------------------------------------------------------------------
// 11. PR #7 Re-Review: Deterministic barrier SessionStore tests for
//     old auth commit vs cancel_sign_in / newer begin_sign_in, and atomic local logout
// -----------------------------------------------------------------------------

struct SaveBarrier {
    entered_tx: std::sync::mpsc::SyncSender<()>,
    release_rx: std::sync::mpsc::Receiver<()>,
    fail_uncertain: bool,
}

struct BarrierSessionStore {
    inner: InMemorySessionStore,
    save_barrier: Mutex<Option<SaveBarrier>>,
}

impl BarrierSessionStore {
    fn new() -> Self {
        Self {
            inner: InMemorySessionStore::new(),
            save_barrier: Mutex::new(None),
        }
    }

    fn arm_save_barrier(
        &self,
        fail_uncertain: bool,
    ) -> (
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::SyncSender<()>,
    ) {
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        if let Ok(mut guard) = self.save_barrier.lock() {
            *guard = Some(SaveBarrier {
                entered_tx,
                release_rx,
                fail_uncertain,
            });
        }
        (entered_rx, release_tx)
    }
}

impl SessionStore for BarrierSessionStore {
    fn save_atomic(&self, record: &StoredSessionRecord) -> Result<(), SessionStoreError> {
        let barrier = self.save_barrier.lock().ok().and_then(|mut g| g.take());
        if let Some(b) = barrier {
            let _ = b.entered_tx.send(());
            let _ = b.release_rx.recv_timeout(std::time::Duration::from_secs(2));
            if b.fail_uncertain {
                self.inner.fail_next_save_uncertain();
            }
        }
        self.inner.save_atomic(record)
    }

    fn load(&self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
        self.inner.load()
    }

    fn mark_cleanup_pending(&self) -> Result<(), SessionStoreError> {
        self.inner.mark_cleanup_pending()
    }

    fn complete_cleanup(&self) -> Result<(), SessionStoreError> {
        self.inner.complete_cleanup()
    }

    fn is_cleanup_pending(&self) -> Result<bool, SessionStoreError> {
        self.inner.is_cleanup_pending()
    }
}

fn make_2fa_full_responders(
    dsid: &'static str,
) -> (Vec<AuthAsyncResponder>, Vec<SessionAsyncResponder>) {
    let mut auth = make_2fa_auth_responders_for_begin();
    auth.push(Box::new(|_req| {
        Box::pin(async move {
            Ok(AuthHttpResponse {
                status: 204,
                final_scope: RequestScope::Auth,
                auth_headers: AuthHeaderSnapshot::default(),
                body: Bytes::new(),
            })
        })
    }));
    auth.push(Box::new(|_req| {
        Box::pin(async move {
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
    }));
    let sess: Vec<SessionAsyncResponder> = vec![Box::new(move |_req| {
        Box::pin(async move { make_account_login_response(dsid) })
    })];
    (auth, sess)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn barrier_store_linearizes_auth_commit_against_cancel_and_new_begin() -> TestResult {
    // Subcase A: verify_second_factor parked inside save_atomic() -> concurrent cancel_sign_in()
    // MUST block until save_atomic() finishes (cannot complete before old commit publishes).
    let (auth_r, sess_r) = make_2fa_full_responders("9990301");
    let store = Arc::new(BarrierSessionStore::new());
    let session = SessionHandle::new(
        Region::Global,
        Arc::new(ScriptedSessionClient::new(Vec::new())),
        Arc::clone(&store),
    )?;
    let facade = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::new(auth_r, sess_r)),
        session,
        Arc::new(ScriptedMediaClient::new(Vec::new())),
        FacadeLimits::default(),
    )?);

    let attempt1 = match facade
        .begin_sign_in(
            "a@icloud.com",
            SecretPassword::new("pw-a")?,
            CancellationToken::new(),
        )
        .await?
    {
        SignInOutcome::SecondFactorRequired { attempt_id, .. } => attempt_id,
        other => return Err(format!("expected 2FA, got {other:?}").into()),
    };

    let (entered_rx, release_tx) = store.arm_save_barrier(false);
    let f_verify = Arc::clone(&facade);
    let verify_task = tokio::spawn(async move {
        f_verify
            .verify_second_factor(
                attempt1,
                "123456",
                VerificationMethod::TrustedDevice,
                CancellationToken::new(),
            )
            .await
    });

    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(std::time::Duration::from_secs(2)))
        .await??;

    // Concurrent cancel_sign_in() MUST wait for establish_seed_for_attempt's session_transition_lock.
    let f_cancel = Arc::clone(&facade);
    let mut cancel_task = tokio::task::spawn_blocking(move || f_cancel.cancel_sign_in());
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut cancel_task)
            .await
            .is_err(),
        "cancel_sign_in must linearize with in-progress save_atomic in establish_seed_for_attempt"
    );

    let _ = release_tx.send(());
    let res = verify_task.await??;
    assert!(matches!(res, SignInOutcome::Authenticated(_)));
    cancel_task.await?;

    // Subcase B: CommitUncertain during save_atomic() while a newer begin_sign_in() is waiting ->
    // old commit enters CleanupPending, newer begin_sign_in() sees CleanupPending deterministically.
    let (mut auth_r2, sess_r2) = make_2fa_full_responders("9990302");
    auth_r2.extend(make_2fa_auth_responders_for_begin());
    let store2 = Arc::new(BarrierSessionStore::new());
    let session2 = SessionHandle::new(
        Region::Global,
        Arc::new(ScriptedSessionClient::new(Vec::new())),
        Arc::clone(&store2),
    )?;
    let facade2 = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::new(auth_r2, sess_r2)),
        session2,
        Arc::new(ScriptedMediaClient::new(Vec::new())),
        FacadeLimits::default(),
    )?);

    let attempt2 = match facade2
        .begin_sign_in(
            "b@icloud.com",
            SecretPassword::new("pw-b")?,
            CancellationToken::new(),
        )
        .await?
    {
        SignInOutcome::SecondFactorRequired { attempt_id, .. } => attempt_id,
        other => return Err(format!("expected 2FA, got {other:?}").into()),
    };

    let (entered_rx2, release_tx2) = store2.arm_save_barrier(true);
    let f_verify2 = Arc::clone(&facade2);
    let verify_task2 = tokio::spawn(async move {
        f_verify2
            .verify_second_factor(
                attempt2,
                "123456",
                VerificationMethod::TrustedDevice,
                CancellationToken::new(),
            )
            .await
    });

    tokio::task::spawn_blocking(move || {
        entered_rx2.recv_timeout(std::time::Duration::from_secs(2))
    })
    .await??;

    let f_new = Arc::clone(&facade2);
    let mut new_begin_task = tokio::spawn(async move {
        f_new
            .begin_sign_in(
                "c@icloud.com",
                SecretPassword::new("pw-c")?,
                CancellationToken::new(),
            )
            .await
    });

    // Newer begin_sign_in() MUST wait for old establish_seed_for_attempt's session_transition_lock.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut new_begin_task)
            .await
            .is_err(),
        "new begin_sign_in must linearize with in-progress establish_seed_for_attempt"
    );

    let _ = release_tx2.send(());
    assert_eq!(
        verify_task2.await?,
        Err(FacadeError::Session(icloud_session::SessionError::Storage(
            SessionStoreError::CommitUncertain
        )))
    );
    assert_eq!(new_begin_task.await?, Err(FacadeError::CleanupPending));
    assert_eq!(
        facade2.status().summary.state,
        SessionStateKind::CleanupPending
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logout_atomic_local_phase_eliminates_window_against_concurrent_establish() -> TestResult {
    let remote_logout_started = Arc::new(Notify::new());
    let remote_logout_started_c = Arc::clone(&remote_logout_started);
    let (release_remote_tx, release_remote_rx) = oneshot::channel::<()>();

    let session_client = Arc::new(ScriptedSessionClient::new(vec![Box::new(move |_req| {
        Box::pin(async move {
            remote_logout_started_c.notify_one();
            let _ = release_remote_rx.await;
            Ok(ok_session_resp(Region::Global, Vec::new(), Bytes::new()))
        })
    })]));
    let store = Arc::new(InMemorySessionStore::new());
    let session = SessionHandle::new(Region::Global, Arc::clone(&session_client), store)?;
    let facade = Arc::new(AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::new(ScriptedAuthClient::empty()),
        session,
        Arc::new(ScriptedMediaClient::new(Vec::new())),
        FacadeLimits::default(),
    )?);

    facade.establish_seed(make_seed(
        Region::Global,
        "9990401",
        Some("https://p42-ckdatabasews.icloud.com"),
    )?)?;

    // Start logout; before remote POST finishes, local phase has ALREADY atomically moved
    // SessionHandle into CleanupPending under session_transition_lock.
    let f_logout = Arc::clone(&facade);
    let logout_task = tokio::spawn(async move { f_logout.logout(CancellationToken::new()).await });
    remote_logout_started.notified().await;

    // Concurrent establish_seed MUST fail closed with CleanupPending (zero window to sneak in
    // a new session that would later be wiped by finish_logout).
    assert_eq!(
        facade.establish_seed(make_seed(
            Region::Global,
            "9990402",
            Some("https://p55-ckdatabasews.icloud.com"),
        )?),
        Err(FacadeError::CleanupPending)
    );
    assert_eq!(
        facade.status().summary.state,
        SessionStateKind::CleanupPending
    );

    let _ = release_remote_tx.send(());
    logout_task.await??;
    assert_eq!(facade.status().summary.state, SessionStateKind::LoggedOut);

    // After logout finishes cleanly, establishing the new session succeeds.
    let established = facade.establish_seed(make_seed(
        Region::Global,
        "9990402",
        Some("https://p55-ckdatabasews.icloud.com"),
    )?)?;
    assert_eq!(established.summary.state, SessionStateKind::Active);
    Ok(())
}
