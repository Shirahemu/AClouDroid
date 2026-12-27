//! Deterministic pure and local-TLS test suites for `icloud-transport`.
//!
//! Uses synthetic hosts, synthetic credentials, and ephemeral self-signed certificates
//! generated in memory with `rcgen`. Never makes real network requests.

use std::collections::VecDeque;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use icloud_policy::{RequestScope, Violation, validate};
use icloud_types::{ErrorCode, Region};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::auth::{AuthEndpoint, AuthRequest, AuthSessionHeaders, ICLOUD_WEB_WIDGET_KEY};
use crate::body::BodySource;
use crate::cancel::CancellationToken;
use crate::client::Transport;
use crate::config::{BodyLimits, TimeoutConfig, TransportConfig};
use crate::connector::{
    ExecuteFuture, HttpExecutor, ValidatedConnector, WireRequest, WireResponse,
};
use crate::dns::{DnsResolver, ResolveFuture, filter_public_addrs};
use crate::error::{TimeoutStage, TransportError};
use crate::headers::{AppleHeaderName, SafeHeaderName, SecretValue, SessionCredentials};
use crate::request::{Method, Request, RequestBody};

const GLOBAL: RequestScope = RequestScope::Session(Region::Global);
const CHINA: RequestScope = RequestScope::Session(Region::MainlandChina);
const COOKIE_FREE: RequestScope = RequestScope::CookieFree;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Debug)]
struct RecordedRequest {
    method: http::Method,
    headers: HeaderMap,
    body: Bytes,
}

type MockResponseFn = Box<dyn FnOnce(&WireRequest) -> Result<WireResponse, TransportError> + Send>;

struct MockExecutor {
    recorded: Mutex<Vec<RecordedRequest>>,
    responses: Mutex<VecDeque<MockResponseFn>>,
}

impl MockExecutor {
    fn new(responses: Vec<MockResponseFn>) -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        }
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        match self.recorded.lock() {
            Ok(guard) => guard
                .iter()
                .map(|r| RecordedRequest {
                    method: r.method.clone(),
                    headers: r.headers.clone(),
                    body: r.body.clone(),
                })
                .collect(),
            Err(_) => panic!("mock executor lock poisoned"),
        }
    }
}

impl HttpExecutor for MockExecutor {
    fn execute<'a>(
        &'a self,
        request: WireRequest,
        _timeouts: TimeoutConfig,
        _total_deadline: Instant,
        _cancel: CancellationToken,
    ) -> ExecuteFuture<'a> {
        Box::pin(async move {
            {
                let Ok(mut rec) = self.recorded.lock() else {
                    return Err(TransportError::ProtocolError);
                };
                rec.push(RecordedRequest {
                    method: request.method.clone(),
                    headers: request.headers.clone(),
                    body: request.body.clone(),
                });
            }
            let next_fn = {
                let Ok(mut q) = self.responses.lock() else {
                    return Err(TransportError::ProtocolError);
                };
                q.pop_front()
            };
            let Some(responder) = next_fn else {
                return Err(TransportError::ProtocolError);
            };
            responder(&request)
        })
    }
}

fn channel_body(chunks: Vec<Result<Bytes, TransportError>>) -> BodySource {
    let (tx, rx) = mpsc::channel(chunks.len().max(1));
    tokio::spawn(async move {
        for chunk in chunks {
            if tx.send(chunk).await.is_err() {
                break;
            }
        }
    });
    BodySource::Channel(rx)
}

fn ok_response(body: &'static [u8]) -> MockResponseFn {
    Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from(body.len() as u64),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(Bytes::from_static(body))]),
        })
    })
}

fn redirect_response(status: StatusCode, location: &'static str) -> MockResponseFn {
    Box::new(move |_| {
        let mut headers = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(location) {
            headers.insert(http::header::LOCATION, val);
        }
        Ok(WireResponse {
            status,
            headers,
            body: channel_body(Vec::new()),
        })
    })
}

fn gzip_bytes(raw: &[u8]) -> Result<Bytes, Box<dyn std::error::Error>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw)?;
    Ok(Bytes::from(encoder.finish()?))
}

fn synthetic_creds() -> Result<SessionCredentials, TransportError> {
    let apple_hdr = AppleHeaderName::parse("X-Apple-Synthetic-Token")?;
    let icloud_hdr = AppleHeaderName::parse("X-iCloud-Synthetic-Session")?;
    SessionCredentials::new()
        .with_cookie(SecretValue::new("X-APPLE-WEBAUTH-TOKEN=fake-cookie-val")?)
        .with_authorization(SecretValue::new("Bearer fake-bearer-token")?)
        .with_apple_header(apple_hdr, SecretValue::new("fake-apple-hdr-val")?)?
        .with_apple_header(icloud_hdr, SecretValue::new("fake-icloud-hdr-val")?)
        .map(|c| c.with_region_origin(true))
}

#[tokio::test]
async fn session_requests_deliver_sensitive_credentials() -> TestResult {
    for (raw_url, scope, expected_origin, expected_referer) in [
        (
            "https://p68-drivews.icloud.com/ws/item",
            GLOBAL,
            "https://www.icloud.com",
            "https://www.icloud.com/",
        ),
        (
            "https://p68-drivews.icloud.com.cn/ws/item",
            CHINA,
            "https://www.icloud.com.cn",
            "https://www.icloud.com.cn/",
        ),
    ] {
        let mock = Arc::new(MockExecutor::new(vec![ok_response(b"{}")]));
        let transport = Transport::with_executor(TransportConfig::default(), mock.clone())?;
        let url = validate(raw_url, scope)?;
        let req = Request::get(url)
            .header(SafeHeaderName::Accept, "application/json")?
            .credentials(synthetic_creds()?)
            .build()?;

        let resp = transport.send(req).await?;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.final_scope(), scope);
        assert_eq!(resp.redirects_followed(), 0);
        assert_eq!(resp.read_bounded_bytes().await?, Bytes::from_static(b"{}"));

        let recorded = mock.recorded();
        assert_eq!(recorded.len(), 1);
        let h = &recorded[0].headers;

        // Every credential header value (including Apple/iCloud headers) must be marked sensitive.
        let cookie_val = h.get(http::header::COOKIE);
        assert!(cookie_val.is_some_and(HeaderValue::is_sensitive));
        assert_eq!(
            cookie_val.and_then(|v| v.to_str().ok()),
            Some("X-APPLE-WEBAUTH-TOKEN=fake-cookie-val")
        );
        let auth_val = h.get(http::header::AUTHORIZATION);
        assert!(auth_val.is_some_and(HeaderValue::is_sensitive));
        assert_eq!(
            auth_val.and_then(|v| v.to_str().ok()),
            Some("Bearer fake-bearer-token")
        );
        let apple_val = h.get("x-apple-synthetic-token");
        assert!(apple_val.is_some_and(HeaderValue::is_sensitive));
        assert_eq!(
            apple_val.and_then(|v| v.to_str().ok()),
            Some("fake-apple-hdr-val")
        );
        let icloud_val = h.get("x-icloud-synthetic-session");
        assert!(icloud_val.is_some_and(HeaderValue::is_sensitive));
        assert_eq!(
            icloud_val.and_then(|v| v.to_str().ok()),
            Some("fake-icloud-hdr-val")
        );

        assert_eq!(
            h.get(http::header::ORIGIN).and_then(|v| v.to_str().ok()),
            Some(expected_origin)
        );
        assert_eq!(
            h.get(http::header::REFERER).and_then(|v| v.to_str().ok()),
            Some(expected_referer)
        );
        assert_eq!(
            h.get(http::header::ACCEPT).and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
    }
    Ok(())
}

#[tokio::test]
async fn cookie_free_rejects_credentials_and_sends_identity_for_range() -> TestResult {
    let url = validate(
        "https://cvws.icloud-content.com/blob?sig=fake-signature-123",
        COOKIE_FREE,
    )?;

    let err = Request::get(url.clone())
        .credentials(synthetic_creds()?)
        .build()
        .err();
    assert_eq!(err, Some(TransportError::CredentialsNotAllowedInScope));

    let mock = Arc::new(MockExecutor::new(vec![ok_response(b"blob-data")]));
    let transport = Transport::with_executor(TransportConfig::default(), mock.clone())?;
    let req = Request::get(url)
        .header(SafeHeaderName::Range, "bytes=0-8")?
        .build()?;
    let resp = transport.send(req).await?;
    assert_eq!(resp.final_scope(), COOKIE_FREE);
    assert_eq!(
        resp.read_bounded_bytes().await?,
        Bytes::from_static(b"blob-data")
    );

    let recorded = mock.recorded();
    assert_eq!(recorded.len(), 1);
    let h = &recorded[0].headers;
    assert!(h.get(http::header::COOKIE).is_none());
    assert!(h.get(http::header::AUTHORIZATION).is_none());
    assert!(h.get(http::header::ORIGIN).is_none());
    assert!(h.get(http::header::REFERER).is_none());
    assert_eq!(
        h.get(http::header::RANGE).and_then(|v| v.to_str().ok()),
        Some("bytes=0-8")
    );
    // Ranged media requests automatically advertise identity-only encoding.
    assert_eq!(
        h.get(http::header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("identity")
    );
    Ok(())
}

#[tokio::test]
async fn identity_only_rejects_unexpected_gzip_response() -> TestResult {
    let gzipped = gzip_bytes(b"unexpected-gzip-media")?;
    let mock = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(gzipped)]),
        })
    })]));
    let transport = Transport::with_executor(TransportConfig::default(), mock.clone())?;
    let url = validate("https://cvws.icloud-content.com/video.mp4", COOKIE_FREE)?;
    let req = Request::get(url).identity_only().build()?;
    assert_eq!(
        transport.send(req).await.err(),
        Some(TransportError::UnsupportedEncoding)
    );
    assert_eq!(
        mock.recorded()[0]
            .headers
            .get(http::header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("identity")
    );
    Ok(())
}

#[tokio::test]
async fn cross_origin_and_back_to_origin_strips_creds_conditionals_and_metadata() -> TestResult {
    let mock = Arc::new(MockExecutor::new(vec![
        redirect_response(StatusCode::FOUND, "/step2"),
        redirect_response(
            StatusCode::FOUND,
            "https://cvws.icloud-content.com/cdn?sig=fake",
        ),
        redirect_response(StatusCode::FOUND, "https://p68-drivews.icloud.com/final"),
        ok_response(b"done"),
    ]));
    let transport = Transport::with_executor(TransportConfig::default(), mock.clone())?;
    let url = validate("https://p68-drivews.icloud.com/step1", GLOBAL)?;
    let req = Request::get(url)
        .header(SafeHeaderName::Accept, "application/octet-stream")?
        .header(SafeHeaderName::Range, "bytes=0-3")?
        .header(SafeHeaderName::AcceptLanguage, "en-US,en;q=0.9")?
        .header(SafeHeaderName::CacheControl, "no-cache")?
        .header(SafeHeaderName::IfMatch, "\"etag-1\"")?
        .header(SafeHeaderName::IfNoneMatch, "\"etag-2\"")?
        .header(
            SafeHeaderName::IfModifiedSince,
            "Wed, 21 Oct 2025 07:28:00 GMT",
        )?
        .header(SafeHeaderName::UserAgent, "AClouDroid-Test/1.0")?
        .credentials(synthetic_creds()?)
        .build()?;

    let resp = transport.send(req).await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.redirects_followed(), 3);
    assert_eq!(resp.final_scope(), COOKIE_FREE);

    let recorded = mock.recorded();
    assert_eq!(recorded.len(), 4);

    // Same-origin hops (0 and 1) retain session credentials and all configured safe headers.
    for hop in [&recorded[0], &recorded[1]] {
        assert!(hop.headers.get(http::header::COOKIE).is_some());
        assert!(hop.headers.get(http::header::AUTHORIZATION).is_some());
        assert!(hop.headers.get("x-apple-synthetic-token").is_some());
        assert!(hop.headers.get("x-icloud-synthetic-session").is_some());
        assert!(hop.headers.get(http::header::ORIGIN).is_some());
        assert!(hop.headers.get(http::header::REFERER).is_some());
        assert!(hop.headers.get(http::header::ACCEPT_LANGUAGE).is_some());
        assert!(hop.headers.get(http::header::CACHE_CONTROL).is_some());
        assert!(hop.headers.get(http::header::IF_MATCH).is_some());
        assert!(hop.headers.get(http::header::IF_NONE_MATCH).is_some());
        assert!(hop.headers.get(http::header::IF_MODIFIED_SINCE).is_some());
        assert!(hop.headers.get(http::header::USER_AGENT).is_some());
        assert!(hop.headers.get(http::header::ACCEPT).is_some());
        assert!(hop.headers.get(http::header::RANGE).is_some());
    }

    // Cross-origin hop (2) and back-to-origin hop (3) strip creds, conditionals, language,
    // cache-control, and user-agent, forwarding only Accept and Range.
    for hop in [&recorded[2], &recorded[3]] {
        assert!(hop.headers.get(http::header::COOKIE).is_none());
        assert!(hop.headers.get(http::header::AUTHORIZATION).is_none());
        assert!(hop.headers.get("x-apple-synthetic-token").is_none());
        assert!(hop.headers.get("x-icloud-synthetic-session").is_none());
        assert!(hop.headers.get(http::header::ORIGIN).is_none());
        assert!(hop.headers.get(http::header::REFERER).is_none());
        assert!(hop.headers.get(http::header::ACCEPT_LANGUAGE).is_none());
        assert!(hop.headers.get(http::header::CACHE_CONTROL).is_none());
        assert!(hop.headers.get(http::header::IF_MATCH).is_none());
        assert!(hop.headers.get(http::header::IF_NONE_MATCH).is_none());
        assert!(hop.headers.get(http::header::IF_MODIFIED_SINCE).is_none());
        assert!(hop.headers.get(http::header::USER_AGENT).is_none());
        assert_eq!(
            hop.headers
                .get(http::header::ACCEPT)
                .and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
        assert_eq!(
            hop.headers
                .get(http::header::RANGE)
                .and_then(|v| v.to_str().ok()),
            Some("bytes=0-3")
        );
    }
    Ok(())
}

#[tokio::test]
async fn redirect_limit_and_untrusted_locations_are_rejected() -> TestResult {
    let mock = Arc::new(MockExecutor::new(vec![
        redirect_response(StatusCode::FOUND, "/h1"),
        redirect_response(StatusCode::FOUND, "/h2"),
        redirect_response(StatusCode::FOUND, "/h3"),
        redirect_response(StatusCode::FOUND, "/h4"),
        redirect_response(StatusCode::FOUND, "/h5"),
        redirect_response(StatusCode::FOUND, "/h6"),
    ]));
    let transport = Transport::with_executor(TransportConfig::default(), mock.clone())?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/h0", GLOBAL)?).build()?;
    let err = transport.send(req).await.err();
    assert_eq!(err, Some(TransportError::Policy(Violation::RedirectLimit)));
    assert_eq!(mock.recorded().len(), 6);

    for (location, expected) in [
        (
            "https://evil.example.invalid/steal",
            TransportError::Policy(Violation::UntrustedHost),
        ),
        (
            "http://p68-drivews.icloud.com/downgrade",
            TransportError::Policy(Violation::InsecureScheme),
        ),
        (
            "https://user:pass@p68-drivews.icloud.com/u",
            TransportError::Policy(Violation::UserInfo),
        ),
        (
            "https://p68-drivews.icloud.com/frag#secret",
            TransportError::Policy(Violation::Fragment),
        ),
        (
            "https://p68-drivews.icloud.com:8443/port",
            TransportError::Policy(Violation::Port),
        ),
    ] {
        let m = Arc::new(MockExecutor::new(vec![redirect_response(
            StatusCode::FOUND,
            location,
        )]));
        let t = Transport::with_executor(TransportConfig::default(), m.clone())?;
        let req =
            Request::get(validate("https://p68-drivews.icloud.com/start", GLOBAL)?).build()?;
        assert_eq!(t.send(req).await.err(), Some(expected), "{location}");
        assert_eq!(m.recorded().len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn redirect_matrix_for_301_302_303_307_308_across_methods() -> TestResult {
    for status in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::SEE_OTHER,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        for method in [Method::Get, Method::Head] {
            for target in ["/same", "https://cvws.icloud-content.com/cross"] {
                let m = Arc::new(MockExecutor::new(vec![
                    redirect_response(status, target),
                    ok_response(b""),
                ]));
                let t = Transport::with_executor(TransportConfig::default(), m.clone())?;
                let req = Request::builder(
                    method,
                    validate("https://p68-drivews.icloud.com/start", GLOBAL)?,
                )
                .build()?;
                let resp = t.send(req).await?;
                assert_eq!(resp.status(), 200);
                let rec = m.recorded();
                assert_eq!(rec.len(), 2);
                assert_eq!(rec[1].method, method.to_http());
            }
        }
    }

    for status in [StatusCode::MOVED_PERMANENTLY, StatusCode::FOUND] {
        let m = Arc::new(MockExecutor::new(vec![redirect_response(status, "/next")]));
        let t = Transport::with_executor(TransportConfig::default(), m.clone())?;
        let req = Request::post(validate("https://p68-drivews.icloud.com/post", GLOBAL)?)
            .body(RequestBody::json(Bytes::from_static(b"{\"secret\":1}")))
            .build()?;
        assert_eq!(
            t.send(req).await.err(),
            Some(TransportError::RedirectMethodNotAllowed)
        );
        assert_eq!(m.recorded().len(), 1);
    }

    let m = Arc::new(MockExecutor::new(vec![
        redirect_response(
            StatusCode::SEE_OTHER,
            "https://cvws.icloud-content.com/result",
        ),
        ok_response(b"ok"),
    ]));
    let t = Transport::with_executor(TransportConfig::default(), m.clone())?;
    let req = Request::post(validate("https://p68-drivews.icloud.com/post", GLOBAL)?)
        .credentials(synthetic_creds()?)
        .body(RequestBody::json(Bytes::from_static(b"{\"secret\":1}")))
        .build()?;
    let resp = t.send(req).await?;
    assert_eq!(resp.status(), 200);
    let rec = m.recorded();
    assert_eq!(rec.len(), 2);
    assert_eq!(rec[1].method, http::Method::GET);
    assert!(rec[1].body.is_empty());
    assert!(rec[1].headers.get(http::header::CONTENT_TYPE).is_none());
    assert!(rec[1].headers.get(http::header::COOKIE).is_none());

    for status in [
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let same_m = Arc::new(MockExecutor::new(vec![
            redirect_response(status, "/same-post"),
            ok_response(b"ok"),
        ]));
        let same_t = Transport::with_executor(TransportConfig::default(), same_m.clone())?;
        let req = Request::post(validate("https://p68-drivews.icloud.com/post", GLOBAL)?)
            .body(RequestBody::json(Bytes::from_static(b"{\"k\":\"v\"}")))
            .build()?;
        let resp = same_t.send(req).await?;
        assert_eq!(resp.status(), 200);
        let rec = same_m.recorded();
        assert_eq!(rec.len(), 2);
        assert_eq!(rec[1].method, http::Method::POST);
        assert_eq!(rec[1].body, Bytes::from_static(b"{\"k\":\"v\"}"));

        let cross_m = Arc::new(MockExecutor::new(vec![redirect_response(
            status,
            "https://p99-drivews.icloud.com/other-origin",
        )]));
        let cross_t = Transport::with_executor(TransportConfig::default(), cross_m.clone())?;
        let req = Request::post(validate("https://p68-drivews.icloud.com/post", GLOBAL)?)
            .credentials(synthetic_creds()?)
            .body(RequestBody::json(Bytes::from_static(b"{\"secret\":1}")))
            .build()?;
        assert_eq!(
            cross_t.send(req).await.err(),
            Some(TransportError::CrossOriginBodyReplayBlocked)
        );
        assert_eq!(cross_m.recorded().len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn request_override_is_capped_by_success_and_error_ceilings() -> TestResult {
    let config = TransportConfig {
        limits: BodyLimits {
            max_request_bytes: 1024,
            max_response_bytes: 32,
            max_error_response_bytes: 12,
        },
        ..TransportConfig::default()
    };

    // 1. Oversized override on 2xx identity body cannot exceed max_response_bytes (32).
    let m1 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        Ok(WireResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: channel_body(vec![Ok(Bytes::from_static(&[b'x'; 40]))]),
        })
    })]));
    let t1 = Transport::with_executor(config, m1)?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/a", GLOBAL)?)
        .max_response_bytes(10_000)?
        .build()?;
    assert_eq!(
        t1.send(req).await?.read_bounded_bytes().await.err(),
        Some(TransportError::ResponseTooLarge)
    );

    // 2. Oversized override on 2xx gzip body cannot exceed max_response_bytes (32).
    let gz_40 = gzip_bytes(&[b'g'; 40])?;
    let m2 = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(gz_40)]),
        })
    })]));
    let t2 = Transport::with_executor(config, m2)?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/b", GLOBAL)?)
        .max_response_bytes(10_000)?
        .build()?;
    assert_eq!(
        t2.send(req).await?.read_bounded_bytes().await.err(),
        Some(TransportError::ResponseTooLarge)
    );

    // 3. Oversized override on non-2xx identity body cannot exceed max_error_response_bytes (12).
    let m3 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        Ok(WireResponse {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            headers: HeaderMap::new(),
            body: channel_body(vec![Ok(Bytes::from_static(&[b'e'; 20]))]),
        })
    })]));
    let t3 = Transport::with_executor(config, m3)?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/c", GLOBAL)?)
        .max_response_bytes(10_000)?
        .build()?;
    assert_eq!(
        t3.send(req).await?.read_bounded_bytes().await.err(),
        Some(TransportError::ResponseTooLarge)
    );

    // 4. Oversized override on non-2xx gzip body cannot exceed max_error_response_bytes (12).
    let gz_20 = gzip_bytes(&[b'e'; 20])?;
    let m4 = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        Ok(WireResponse {
            status: StatusCode::BAD_GATEWAY,
            headers,
            body: channel_body(vec![Ok(gz_20)]),
        })
    })]));
    let t4 = Transport::with_executor(config, m4)?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/d", GLOBAL)?)
        .max_response_bytes(10_000)?
        .build()?;
    assert_eq!(
        t4.send(req).await?.read_bounded_bytes().await.err(),
        Some(TransportError::ResponseTooLarge)
    );

    // 5. Tighter override (8 < 32) is enforced.
    let m5 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        Ok(WireResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: channel_body(vec![Ok(Bytes::from_static(&[b't'; 16]))]),
        })
    })]));
    let t5 = Transport::with_executor(config, m5)?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/e", GLOBAL)?)
        .max_response_bytes(8)?
        .build()?;
    assert_eq!(
        t5.send(req).await?.read_bounded_bytes().await.err(),
        Some(TransportError::ResponseTooLarge)
    );
    Ok(())
}

#[tokio::test]
async fn stream_persists_terminal_failures_separately_from_verified_eof() -> TestResult {
    let config = TransportConfig {
        limits: BodyLimits {
            max_request_bytes: 1024,
            max_response_bytes: 16,
            max_error_response_bytes: 16,
        },
        ..TransportConfig::default()
    };

    // 1. ResponseTooLarge persists across repeated next_chunk() calls.
    let m1 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        Ok(WireResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: channel_body(vec![Ok(Bytes::from_static(&[b'a'; 32]))]),
        })
    })]));
    let t1 = Transport::with_executor(config, m1)?;
    let mut s1 = t1
        .send(Request::get(validate("https://p68-drivews.icloud.com/1", GLOBAL)?).build()?)
        .await?
        .into_stream();
    assert_eq!(s1.next_chunk().await, Err(TransportError::ResponseTooLarge));
    assert_eq!(s1.next_chunk().await, Err(TransportError::ResponseTooLarge));

    // 2. StreamTruncated persists across repeated next_chunk() calls.
    let m2 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(Bytes::from_static(b"1234"))]),
        })
    })]));
    let t2 = Transport::with_executor(config, m2)?;
    let mut s2 = t2
        .send(Request::get(validate("https://p68-drivews.icloud.com/2", GLOBAL)?).build()?)
        .await?
        .into_stream();
    assert_eq!(s2.next_chunk().await?, Some(Bytes::from_static(b"1234")));
    assert_eq!(s2.next_chunk().await, Err(TransportError::StreamTruncated));
    assert_eq!(s2.next_chunk().await, Err(TransportError::StreamTruncated));

    // 3. Cancelled persists across repeated next_chunk() calls.
    let (tx, rx) = mpsc::channel(1);
    let m3 = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        Ok(WireResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: BodySource::Channel(rx),
        })
    })]));
    let t3 = Transport::with_executor(config, m3)?;
    let cancel = CancellationToken::new();
    let mut s3 = t3
        .send(
            Request::get(validate("https://p68-drivews.icloud.com/3", GLOBAL)?)
                .cancellation(cancel.clone())
                .build()?,
        )
        .await?
        .into_stream();
    cancel.cancel();
    assert_eq!(s3.next_chunk().await, Err(TransportError::Cancelled));
    assert_eq!(s3.next_chunk().await, Err(TransportError::Cancelled));
    drop(tx);

    // 4. Verified EOF persists cleanly across repeated next_chunk() calls.
    let m4 = Arc::new(MockExecutor::new(vec![ok_response(b"ok")]));
    let t4 = Transport::with_executor(config, m4)?;
    let mut s4 = t4
        .send(Request::get(validate("https://p68-drivews.icloud.com/4", GLOBAL)?).build()?)
        .await?
        .into_stream();
    assert_eq!(s4.next_chunk().await?, Some(Bytes::from_static(b"ok")));
    assert_eq!(s4.next_chunk().await?, None);
    assert_eq!(s4.next_chunk().await?, None);
    Ok(())
}

#[tokio::test]
async fn head_204_and_304_preserve_representation_length_and_reject_body() -> TestResult {
    let config = TransportConfig {
        limits: BodyLimits {
            max_request_bytes: 1024,
            max_response_bytes: 32,
            max_error_response_bytes: 32,
        },
        ..TransportConfig::default()
    };

    // 1. HEAD with Content-Length > max_response_bytes succeeds with empty transfer body.
    let m_head = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_static("1000000"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(Vec::new()),
        })
    })]));
    let t_head = Transport::with_executor(config, m_head)?;
    let resp = t_head
        .send(Request::head(validate("https://p68-drivews.icloud.com/h", GLOBAL)?).build()?)
        .await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.content_length(), Some(1_000_000));
    assert!(resp.read_bounded_bytes().await?.is_empty());

    // 2. 204 No Content succeeds with empty body.
    let m_204 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        Ok(WireResponse {
            status: StatusCode::NO_CONTENT,
            headers: HeaderMap::new(),
            body: channel_body(Vec::new()),
        })
    })]));
    let t_204 = Transport::with_executor(config, m_204)?;
    let resp = t_204
        .send(Request::get(validate("https://p68-drivews.icloud.com/204", GLOBAL)?).build()?)
        .await?;
    assert_eq!(resp.status(), 204);
    assert!(resp.read_bounded_bytes().await?.is_empty());

    // 3. 304 Not Modified with representation Content-Length > max_response_bytes succeeds.
    let m_304 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_static("500000"),
        );
        Ok(WireResponse {
            status: StatusCode::NOT_MODIFIED,
            headers,
            body: channel_body(Vec::new()),
        })
    })]));
    let t_304 = Transport::with_executor(config, m_304)?;
    let resp = t_304
        .send(Request::get(validate("https://p68-drivews.icloud.com/304", GLOBAL)?).build()?)
        .await?;
    assert_eq!(resp.status(), 304);
    assert_eq!(resp.content_length(), Some(500_000));
    assert!(resp.read_bounded_bytes().await?.is_empty());

    // 4. Unexpected payload bytes on 204 fail with ProtocolError and persist on retry.
    let m_bad = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        Ok(WireResponse {
            status: StatusCode::NO_CONTENT,
            headers: HeaderMap::new(),
            body: channel_body(vec![Ok(Bytes::from_static(b"illegal"))]),
        })
    })]));
    let t_bad = Transport::with_executor(config, m_bad)?;
    let mut s_bad = t_bad
        .send(Request::get(validate("https://p68-drivews.icloud.com/bad204", GLOBAL)?).build()?)
        .await?
        .into_stream();
    assert_eq!(s_bad.next_chunk().await, Err(TransportError::ProtocolError));
    assert_eq!(s_bad.next_chunk().await, Err(TransportError::ProtocolError));
    Ok(())
}

#[tokio::test]
async fn gzip_decompression_streams_in_bounded_working_memory_chunks() -> TestResult {
    let payload = vec![b'M'; 48 * 1024];
    let gzipped = gzip_bytes(&payload)?;
    let mock = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(gzipped)]),
        })
    })]));
    let config = TransportConfig {
        limits: BodyLimits {
            max_request_bytes: 1024,
            max_response_bytes: 64 * 1024,
            max_error_response_bytes: 1024,
        },
        ..TransportConfig::default()
    };
    let transport = Transport::with_executor(config, mock)?;
    let mut stream = transport
        .send(Request::get(validate("https://p68-drivews.icloud.com/gz", GLOBAL)?).build()?)
        .await?
        .into_stream();

    let mut total = 0usize;
    let mut chunk_count = 0usize;
    while let Some(chunk) = stream.next_chunk().await? {
        assert!(chunk.len() <= 16 * 1024);
        total += chunk.len();
        chunk_count += 1;
    }
    assert_eq!(total, payload.len());
    assert!(chunk_count >= 3);
    Ok(())
}

#[tokio::test]
async fn gzip_framing_enforces_http_eof_and_rejects_trailing_bytes() -> TestResult {
    let valid_gz = gzip_bytes(b"hello-gzip")?;

    // 1. Valid single-member gzip followed by clean HTTP EOF succeeds.
    let valid_clone = valid_gz.clone();
    let m_ok = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from(valid_clone.len() as u64),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(valid_clone)]),
        })
    })]));
    let t_ok = Transport::with_executor(TransportConfig::default(), m_ok)?;
    let resp = t_ok
        .send(Request::get(validate("https://p68-drivews.icloud.com/gz-ok", GLOBAL)?).build()?)
        .await?;
    assert_eq!(
        resp.read_bounded_bytes().await?,
        Bytes::from_static(b"hello-gzip")
    );

    // 2. Valid empty gzip member (0 uncompressed bytes) followed by clean HTTP EOF succeeds.
    let empty_member = gzip_bytes(b"")?;
    let m_empty_member = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(empty_member)]),
        })
    })]));
    let t_empty_member = Transport::with_executor(TransportConfig::default(), m_empty_member)?;
    let resp = t_empty_member
        .send(Request::get(validate("https://p68-drivews.icloud.com/gz-empty", GLOBAL)?).build()?)
        .await?;
    assert!(resp.read_bounded_bytes().await?.is_empty());

    // 3. Zero wire bytes on a non-bodiless Content-Encoding: gzip response fails as truncated.
    let m_zero = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(Vec::new()),
        })
    })]));
    let t_zero = Transport::with_executor(TransportConfig::default(), m_zero)?;
    let mut s_zero = t_zero
        .send(Request::get(validate("https://p68-drivews.icloud.com/gz-zero", GLOBAL)?).build()?)
        .await?
        .into_stream();
    assert_eq!(
        s_zero.next_chunk().await,
        Err(TransportError::StreamTruncated)
    );
    assert_eq!(
        s_zero.next_chunk().await,
        Err(TransportError::StreamTruncated)
    );

    // 4. Trailing buffered bytes in the same frame after gzip member end are rejected.
    let mut with_trailing = valid_gz.to_vec();
    with_trailing.extend_from_slice(b"TRAILING");
    let m_trail_buf = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(Bytes::from(with_trailing))]),
        })
    })]));
    let t_trail_buf = Transport::with_executor(TransportConfig::default(), m_trail_buf)?;
    let mut s_trail_buf = t_trail_buf
        .send(Request::get(validate("https://p68-drivews.icloud.com/gz-tb", GLOBAL)?).build()?)
        .await?
        .into_stream();
    assert_eq!(
        s_trail_buf.next_chunk().await?,
        Some(Bytes::from_static(b"hello-gzip"))
    );
    assert_eq!(
        s_trail_buf.next_chunk().await,
        Err(TransportError::ProtocolError)
    );
    assert_eq!(
        s_trail_buf.next_chunk().await,
        Err(TransportError::ProtocolError)
    );

    // 5. Extra wire frame arriving after gzip member end is rejected (and persists).
    let member1 = valid_gz.clone();
    let member2 = valid_gz;
    let m_extra_frame = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(member1), Ok(member2)]),
        })
    })]));
    let t_extra_frame = Transport::with_executor(TransportConfig::default(), m_extra_frame)?;
    let mut s_extra_frame = t_extra_frame
        .send(Request::get(validate("https://p68-drivews.icloud.com/gz-ef", GLOBAL)?).build()?)
        .await?
        .into_stream();
    assert_eq!(
        s_extra_frame.next_chunk().await?,
        Some(Bytes::from_static(b"hello-gzip"))
    );
    assert_eq!(
        s_extra_frame.next_chunk().await,
        Err(TransportError::ProtocolError)
    );
    assert_eq!(
        s_extra_frame.next_chunk().await,
        Err(TransportError::ProtocolError)
    );

    // 6. Cancellation after gzip member completes while HTTP stream stays open returns Cancelled.
    let (tx, rx) = mpsc::channel(2);
    let m_open = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: BodySource::Channel(rx),
        })
    })]));
    let t_open = Transport::with_executor(TransportConfig::default(), m_open)?;
    let cancel = CancellationToken::new();
    let mut s_open = t_open
        .send(
            Request::get(validate("https://p68-drivews.icloud.com/gz-open", GLOBAL)?)
                .cancellation(cancel.clone())
                .build()?,
        )
        .await?
        .into_stream();
    // Send >256 compressed bytes (incompressible synthetic bytes, <16 KiB) so header
    // prebuffer completes without EOF, first chunk delivers all decompressed bytes, and
    // second next_chunk() reaches Ok(0) and blocks awaiting HTTP EOF until cancelled.
    let mut state: u32 = 0x1234_5678;
    let mut synthetic = Vec::with_capacity(1024);
    for _ in 0..1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        synthetic.push((state >> 24) as u8);
    }
    let pad_gz = gzip_bytes(&synthetic)?;
    assert!(pad_gz.len() >= 256);
    tx.send(Ok(pad_gz)).await?;
    assert_eq!(s_open.next_chunk().await?, Some(Bytes::from(synthetic)));
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_trigger.cancel();
    });
    assert_eq!(s_open.next_chunk().await, Err(TransportError::Cancelled));
    assert_eq!(s_open.next_chunk().await, Err(TransportError::Cancelled));
    drop(tx);
    Ok(())
}

// ---- Local TLS server & pinned DNS connector tests -----------------------------------

struct StaticResolver {
    addrs: Vec<SocketAddr>,
    enforce_public_filter: bool,
}

impl DnsResolver for StaticResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> ResolveFuture<'a> {
        let addrs = self.addrs.clone();
        let enforce = self.enforce_public_filter;
        Box::pin(async move {
            if enforce {
                filter_public_addrs(addrs)
            } else {
                Ok(addrs)
            }
        })
    }
}

struct LocalTlsServer {
    addr: SocketAddr,
    cert_der: CertificateDer<'static>,
    closed_rx: mpsc::UnboundedReceiver<()>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for LocalTlsServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_local_tls_server<F, Fut>(
    san_hosts: Vec<String>,
    handler: F,
) -> Result<LocalTlsServer, Box<dyn std::error::Error>>
where
    F: Fn(http::Request<hyper::body::Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = http::Response<Full<Bytes>>> + Send + 'static,
{
    let certified = rcgen::generate_simple_self_signed(san_hosts)?;
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handler = Arc::new(handler);
    let (closed_tx, closed_rx) = mpsc::unbounded_channel();

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            let closed = closed_tx.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    let _ = closed.send(());
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&handler);
                    async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
                let _ = closed.send(());
            });
        }
    });

    Ok(LocalTlsServer {
        addr,
        cert_der,
        closed_rx,
        handle,
    })
}

fn transport_for_local_tls(
    addr: SocketAddr,
    trusted_cert: Option<CertificateDer<'static>>,
    config: TransportConfig,
) -> Result<Transport, TransportError> {
    let mut roots = RootCertStore::empty();
    if let Some(cert) = trusted_cert {
        roots
            .add(cert)
            .map_err(|_| TransportError::TlsHandshakeFailed)?;
    }
    let resolver = Arc::new(StaticResolver {
        addrs: vec![addr],
        enforce_public_filter: false,
    });
    let connector = ValidatedConnector::with_roots_and_resolver(roots, resolver)?;
    Transport::with_executor(config, Arc::new(connector))
}

#[tokio::test]
async fn tls_accepts_trusted_cert_and_rejects_untrusted_cert() -> TestResult {
    let server = spawn_local_tls_server(vec!["p68-drivews.icloud.com".to_owned()], |_req| async {
        http::Response::new(Full::new(Bytes::from_static(b"hello-tls")))
    })
    .await?;

    let trusted_transport = transport_for_local_tls(
        server.addr,
        Some(server.cert_der.clone()),
        TransportConfig::default(),
    )?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/ping", GLOBAL)?).build()?;
    let resp = trusted_transport.send(req).await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.read_bounded_bytes().await?,
        Bytes::from_static(b"hello-tls")
    );

    let untrusted_transport =
        transport_for_local_tls(server.addr, None, TransportConfig::default())?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/ping", GLOBAL)?).build()?;
    let err = untrusted_transport.send(req).await.err();
    assert_eq!(err, Some(TransportError::TlsHandshakeFailed));
    assert_eq!(err.map(TransportError::code), Some(ErrorCode::Network));
    Ok(())
}

#[tokio::test]
async fn dns_connector_rejects_non_public_addresses_without_dialing() -> TestResult {
    let resolver = Arc::new(StaticResolver {
        addrs: vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 443),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        ],
        enforce_public_filter: true,
    });
    let connector = ValidatedConnector::with_roots_and_resolver(RootCertStore::empty(), resolver)?;
    let transport = Transport::with_executor(TransportConfig::default(), Arc::new(connector))?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/test", GLOBAL)?).build()?;
    let err = transport.send(req).await.err();
    assert_eq!(err, Some(TransportError::BlockedAddress));
    assert_eq!(
        err.map(TransportError::code),
        Some(ErrorCode::PolicyViolation)
    );
    Ok(())
}

#[tokio::test]
async fn tls_redirect_zero_length_and_non_2xx_responses() -> TestResult {
    let server = spawn_local_tls_server(
        vec![
            "p68-drivews.icloud.com".to_owned(),
            "cvws.icloud-content.com".to_owned(),
        ],
        |req| async move {
            match req.uri().path() {
                "/start" => {
                    let mut resp = http::Response::new(Full::new(Bytes::new()));
                    *resp.status_mut() = StatusCode::FOUND;
                    resp.headers_mut().insert(
                        http::header::LOCATION,
                        HeaderValue::from_static("https://cvws.icloud-content.com/file"),
                    );
                    resp
                }
                "/file" => {
                    assert!(req.headers().get(http::header::COOKIE).is_none());
                    http::Response::new(Full::new(Bytes::from_static(b"cdn-bytes")))
                }
                "/empty" => http::Response::new(Full::new(Bytes::new())),
                "/unauth" => {
                    let mut resp = http::Response::new(Full::new(Bytes::from_static(
                        b"{\"reason\":\"session_expired\"}",
                    )));
                    *resp.status_mut() = StatusCode::UNAUTHORIZED;
                    resp
                }
                _ => {
                    let mut resp = http::Response::new(Full::new(Bytes::new()));
                    *resp.status_mut() = StatusCode::NOT_FOUND;
                    resp
                }
            }
        },
    )
    .await?;

    let transport = transport_for_local_tls(
        server.addr,
        Some(server.cert_der.clone()),
        TransportConfig::default(),
    )?;

    let req = Request::get(validate("https://p68-drivews.icloud.com/start", GLOBAL)?)
        .credentials(synthetic_creds()?)
        .build()?;
    let resp = transport.send(req).await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.redirects_followed(), 1);
    assert_eq!(resp.final_scope(), COOKIE_FREE);
    assert_eq!(
        resp.read_bounded_bytes().await?,
        Bytes::from_static(b"cdn-bytes")
    );

    let req = Request::get(validate("https://p68-drivews.icloud.com/empty", GLOBAL)?).build()?;
    let resp = transport.send(req).await?;
    assert_eq!(resp.status(), 200);
    assert!(resp.read_bounded_bytes().await?.is_empty());

    let req = Request::get(validate("https://p68-drivews.icloud.com/unauth", GLOBAL)?).build()?;
    let resp = transport.send(req).await?;
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.status_error_code(), Some(ErrorCode::AuthExpired));
    assert_eq!(
        resp.read_bounded_bytes().await?,
        Bytes::from_static(b"{\"reason\":\"session_expired\"}")
    );
    Ok(())
}

#[tokio::test]
async fn socket_closes_promptly_on_cancel_header_timeout_and_stream_drop() -> TestResult {
    // 1. Cancel before headers closes server connection promptly.
    let mut slow_server =
        spawn_local_tls_server(vec!["p68-drivews.icloud.com".to_owned()], |_req| async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            http::Response::new(Full::new(Bytes::from_static(b"late")))
        })
        .await?;

    let transport = transport_for_local_tls(
        slow_server.addr,
        Some(slow_server.cert_der.clone()),
        TransportConfig {
            timeouts: TimeoutConfig {
                response_headers: Duration::from_secs(5),
                total: Duration::from_secs(10),
                ..TimeoutConfig::default()
            },
            ..TransportConfig::default()
        },
    )?;

    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel_trigger.cancel();
    });

    let req = Request::get(validate("https://p68-drivews.icloud.com/slow", GLOBAL)?)
        .cancellation(cancel)
        .build()?;
    assert_eq!(
        transport.send(req).await.err(),
        Some(TransportError::Cancelled)
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(500), slow_server.closed_rx.recv()).await?,
        Some(())
    );

    // 2. Timeout before headers closes server connection promptly.
    let timeout_transport = transport_for_local_tls(
        slow_server.addr,
        Some(slow_server.cert_der.clone()),
        TransportConfig {
            timeouts: TimeoutConfig {
                response_headers: Duration::from_millis(80),
                total: Duration::from_secs(5),
                ..TimeoutConfig::default()
            },
            ..TransportConfig::default()
        },
    )?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/hang", GLOBAL)?).build()?;
    let err = timeout_transport.send(req).await.err();
    assert_eq!(
        err,
        Some(TransportError::Timeout(TimeoutStage::ResponseHeaders))
    );
    assert_eq!(err.map(TransportError::code), Some(ErrorCode::Timeout));
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(500), slow_server.closed_rx.recv()).await?,
        Some(())
    );

    // 3. Dropping an unread response stream closes the server connection promptly.
    let mut body_server =
        spawn_local_tls_server(vec!["p68-drivews.icloud.com".to_owned()], |_req| async {
            http::Response::new(Full::new(Bytes::from(vec![b'D'; 64 * 1024])))
        })
        .await?;
    let drop_transport = transport_for_local_tls(
        body_server.addr,
        Some(body_server.cert_der.clone()),
        TransportConfig::default(),
    )?;
    let resp = drop_transport
        .send(Request::get(validate("https://p68-drivews.icloud.com/drop", GLOBAL)?).build()?)
        .await?;
    drop(resp);
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(500), body_server.closed_rx.recv()).await?,
        Some(())
    );
    Ok(())
}

#[tokio::test]
async fn typed_content_range_and_bounded_retry_after_parsing() -> TestResult {
    use crate::body::{ContentRange, MAX_RETRY_AFTER};

    let make_resp = |status: StatusCode, headers: HeaderMap, body: &'static [u8]| {
        let (tx, rx) = mpsc::channel(4);
        let _ = tx.try_send(Ok(Bytes::from_static(body)));
        drop(tx);
        Ok(WireResponse {
            status,
            headers,
            body: BodySource::Channel(rx),
        })
    };

    // 1. Valid 206 with single Content-Range + 429 with bounded Retry-After + malformed/duplicate Content-Range.
    let mut h_206 = HeaderMap::new();
    h_206.insert(
        http::header::CONTENT_RANGE,
        HeaderValue::from_static("bytes 10-19/100"),
    );
    h_206.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("10"));

    let mut h_429_clamped = HeaderMap::new();
    h_429_clamped.insert(
        http::header::RETRY_AFTER,
        HeaderValue::from_static("9999999"),
    );

    let mut h_429_exact = HeaderMap::new();
    h_429_exact.insert(http::header::RETRY_AFTER, HeaderValue::from_static("45"));

    let mut h_429_bad = HeaderMap::new();
    h_429_bad.insert(
        http::header::RETRY_AFTER,
        HeaderValue::from_static("not-a-number"),
    );

    let mut h_dup_cr = HeaderMap::new();
    h_dup_cr.append(
        http::header::CONTENT_RANGE,
        HeaderValue::from_static("bytes 0-9/100"),
    );
    h_dup_cr.append(
        http::header::CONTENT_RANGE,
        HeaderValue::from_static("bytes 0-9/100"),
    );

    let mut h_bad_cr = HeaderMap::new();
    h_bad_cr.insert(
        http::header::CONTENT_RANGE,
        HeaderValue::from_static("bytes 20-10/100"),
    );

    let mut h_unsatisfied_206 = HeaderMap::new();
    h_unsatisfied_206.insert(
        http::header::CONTENT_RANGE,
        HeaderValue::from_static("bytes */1024"),
    );

    let mut h_416 = HeaderMap::new();
    h_416.insert(
        http::header::CONTENT_RANGE,
        HeaderValue::from_static("bytes */1024"),
    );

    let exec = Arc::new(MockExecutor::new(vec![
        Box::new(move |_| make_resp(StatusCode::PARTIAL_CONTENT, h_206, b"0123456789")),
        Box::new(move |_| make_resp(StatusCode::TOO_MANY_REQUESTS, h_429_clamped, b"{}")),
        Box::new(move |_| make_resp(StatusCode::TOO_MANY_REQUESTS, h_429_exact, b"{}")),
        Box::new(move |_| make_resp(StatusCode::TOO_MANY_REQUESTS, h_429_bad, b"{}")),
        Box::new(move |_| make_resp(StatusCode::PARTIAL_CONTENT, h_dup_cr, b"0123456789")),
        Box::new(move |_| make_resp(StatusCode::PARTIAL_CONTENT, h_bad_cr, b"")),
        Box::new(move |_| make_resp(StatusCode::PARTIAL_CONTENT, h_unsatisfied_206, b"")),
        Box::new(move |_| make_resp(StatusCode::RANGE_NOT_SATISFIABLE, h_416, b"")),
    ]));

    let transport = Transport::with_executor(TransportConfig::default(), exec)?;
    let cdn_url = validate("https://cvws.icloud-content.com/synth/media", COOKIE_FREE)?;

    let r1 = transport
        .send(
            Request::get(cdn_url.clone())
                .header(SafeHeaderName::Range, "bytes=10-19")?
                .identity_only()
                .build()?,
        )
        .await?;
    assert_eq!(r1.status(), 206);
    assert_eq!(
        r1.content_range(),
        Some(ContentRange::parse("bytes 10-19/100")?)
    );
    assert_eq!(r1.content_range().and_then(ContentRange::len), Some(10));
    assert_eq!(r1.retry_after(), None);

    let r2 = transport
        .send(Request::get(cdn_url.clone()).build()?)
        .await?;
    assert_eq!(r2.status(), 429);
    assert_eq!(r2.retry_after(), Some(MAX_RETRY_AFTER));

    let r3 = transport
        .send(Request::get(cdn_url.clone()).build()?)
        .await?;
    assert_eq!(r3.retry_after(), Some(Duration::from_secs(45)));

    let r4 = transport
        .send(Request::get(cdn_url.clone()).build()?)
        .await?;
    assert_eq!(r4.retry_after(), None);

    let err_dup = transport
        .send(Request::get(cdn_url.clone()).build()?)
        .await
        .err();
    assert_eq!(err_dup, Some(TransportError::ProtocolError));

    let err_bad = transport
        .send(Request::get(cdn_url.clone()).build()?)
        .await
        .err();
    assert_eq!(err_bad, Some(TransportError::ProtocolError));

    let err_unsatisfied_206 = transport
        .send(Request::get(cdn_url.clone()).build()?)
        .await
        .err();
    assert_eq!(err_unsatisfied_206, Some(TransportError::ProtocolError));

    let r_416 = transport.send(Request::get(cdn_url).build()?).await?;
    assert_eq!(r_416.status(), 416);
    assert_eq!(r_416.content_range(), None);
    Ok(())
}

#[tokio::test]
async fn auth_requests_emit_only_allowlisted_headers_and_extract_auth_response_headers()
-> TestResult {
    let executor = Arc::new(MockExecutor::new(vec![Box::new(|wire| {
        assert_eq!(wire.host, "idmsa.apple.com");
        assert_eq!(wire.port, 443);
        assert_eq!(wire.method, http::Method::POST);
        assert_eq!(
            wire.path_and_query,
            "/appleauth/auth/signin/complete?isRememberMeEnabled=true"
        );
        assert_eq!(
            wire.headers
                .get(http::header::ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://idmsa.apple.com")
        );
        assert_eq!(
            wire.headers
                .get(http::header::REFERER)
                .and_then(|v| v.to_str().ok()),
            Some("https://idmsa.apple.com/")
        );
        assert_eq!(
            wire.headers
                .get("x-apple-widget-key")
                .and_then(|v| v.to_str().ok()),
            Some(ICLOUD_WEB_WIDGET_KEY)
        );
        assert_eq!(
            wire.headers
                .get("x-apple-oauth-redirect-uri")
                .and_then(|v| v.to_str().ok()),
            Some("https://www.icloud.com.cn")
        );
        assert_eq!(
            wire.headers
                .get("x-apple-frame-id")
                .and_then(|v| v.to_str().ok()),
            Some("frame-synthetic-01")
        );
        assert!(wire.headers.get(http::header::COOKIE).is_none());
        assert!(wire.headers.get(http::header::AUTHORIZATION).is_none());

        let scnt = wire
            .headers
            .get("scnt")
            .ok_or(TransportError::ProtocolError)?;
        assert!(scnt.is_sensitive());
        assert_eq!(scnt.to_str().ok(), Some("synthetic-scnt-in"));

        let sid = wire
            .headers
            .get("x-apple-id-session-id")
            .ok_or(TransportError::ProtocolError)?;
        assert!(sid.is_sensitive());
        assert_eq!(sid.to_str().ok(), Some("synthetic-sid-in"));

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert("scnt", HeaderValue::from_static("synthetic-scnt-out"));
        resp_headers.insert(
            "x-apple-id-session-id",
            HeaderValue::from_static("synthetic-sid-out"),
        );
        resp_headers.insert(
            "x-apple-session-token",
            HeaderValue::from_static("synthetic-sess-tok"),
        );
        resp_headers.insert(
            "x-apple-twosv-trust-token",
            HeaderValue::from_static("synthetic-trust-tok"),
        );
        resp_headers.insert(
            http::header::SET_COOKIE,
            HeaderValue::from_static("SHOULD_NOT_BE_COLLECTED=1"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers: resp_headers,
            body: channel_body(vec![Ok(Bytes::from_static(b"{}"))]),
        })
    })]));

    let transport = Transport::with_executor(TransportConfig::default(), executor)?;
    let req = AuthRequest::builder(
        AuthEndpoint::SignInComplete,
        Region::MainlandChina,
        "frame-synthetic-01",
    )
    .session_headers(
        AuthSessionHeaders::new()
            .with_scnt(SecretValue::new("synthetic-scnt-in")?)
            .with_apple_id_session_id(SecretValue::new("synthetic-sid-in")?),
    )
    .body(RequestBody::json(Bytes::from_static(b"{\"m1\":\"abc\"}")))
    .build()?;

    let resp = transport.send_auth(req).await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.final_scope(), RequestScope::Auth);
    assert!(resp.set_cookies().is_empty());

    let auth_hdrs = resp.auth_headers().ok_or(TransportError::ProtocolError)?;
    assert_eq!(
        auth_hdrs.scnt().map(SecretValue::expose_secret),
        Some("synthetic-scnt-out")
    );
    assert_eq!(
        auth_hdrs
            .apple_id_session_id()
            .map(SecretValue::expose_secret),
        Some("synthetic-sid-out")
    );
    assert_eq!(
        auth_hdrs
            .apple_session_token()
            .map(SecretValue::expose_secret),
        Some("synthetic-sess-tok")
    );
    assert_eq!(
        auth_hdrs
            .apple_twosv_trust_token()
            .map(SecretValue::expose_secret),
        Some("synthetic-trust-tok")
    );
    assert!(!auth_hdrs.has_hashcash_challenge());

    let dbg = format!("{auth_hdrs:?}");
    assert!(!dbg.contains("synthetic-scnt-out"));
    assert!(!dbg.contains("synthetic-sess-tok"));
    assert!(!dbg.contains("synthetic-trust-tok"));
    Ok(())
}

#[tokio::test]
async fn auth_requests_reject_all_redirects_without_following() -> TestResult {
    for status in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::SEE_OTHER,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let executor = Arc::new(MockExecutor::new(vec![redirect_response(
            status,
            "https://idmsa.apple.com/appleauth/auth",
        )]));
        let transport = Transport::with_executor(TransportConfig::default(), executor.clone())?;
        let req = AuthRequest::builder(
            AuthEndpoint::SignInInit,
            Region::Global,
            "frame-redirect-test",
        )
        .body(RequestBody::json(Bytes::from_static(b"{\"a\":\"abc\"}")))
        .build()?;

        let err = transport.send_auth(req).await.err();
        assert_eq!(err, Some(TransportError::AuthRedirectBlocked), "{status}");
        assert_eq!(executor.recorded().len(), 1, "must not follow redirect");
    }
    Ok(())
}

#[tokio::test]
async fn auth_response_headers_are_isolated_from_session_and_cookie_free_and_detect_hashcash()
-> TestResult {
    // 1. Hashcash challenge headers are flagged without exposing values.
    let hc_executor = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        let mut headers = HeaderMap::new();
        headers.insert("x-apple-hc-bits", HeaderValue::from_static("12"));
        headers.insert(
            "x-apple-hc-challenge",
            HeaderValue::from_static("SECRET-HC-NONCE"),
        );
        Ok(WireResponse {
            status: StatusCode::FORBIDDEN,
            headers,
            body: channel_body(vec![Ok(Bytes::from_static(b"{}"))]),
        })
    })]));
    let hc_transport = Transport::with_executor(TransportConfig::default(), hc_executor)?;
    let hc_req = AuthRequest::builder(AuthEndpoint::SignInInit, Region::Global, "frame-hc")
        .body(RequestBody::json(Bytes::from_static(b"{}")))
        .build()?;
    let hc_resp = hc_transport.send_auth(hc_req).await?;
    let hc_hdrs = hc_resp
        .auth_headers()
        .ok_or(TransportError::ProtocolError)?;
    assert!(hc_hdrs.has_hashcash_challenge());
    assert!(!format!("{hc_hdrs:?}").contains("SECRET-HC-NONCE"));

    // 2. Session-scoped responses never expose auth_headers.
    let sess_executor = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-apple-session-token",
            HeaderValue::from_static("should-be-ignored-in-session-scope"),
        );
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(Bytes::from_static(b"{}"))]),
        })
    })]));
    let sess_transport = Transport::with_executor(TransportConfig::default(), sess_executor)?;
    let sess_req = Request::get(validate(
        "https://setup.icloud.com/setup/ws/1/validate",
        GLOBAL,
    )?)
    .build()?;
    let sess_resp = sess_transport.send(sess_req).await?;
    assert!(sess_resp.auth_headers().is_none());
    Ok(())
}
