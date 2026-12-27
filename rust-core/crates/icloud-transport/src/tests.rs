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

use crate::body::BodySource;
use crate::cancel::CancellationToken;
use crate::client::Transport;
use crate::config::{BodyLimits, TimeoutConfig, TransportConfig};
use crate::connector::{ExecuteFuture, HttpExecutor, ValidatedConnector, WireRequest, WireResponse};
use crate::dns::{DnsResolver, ResolveFuture, filter_public_addrs};
use crate::error::{TimeoutStage, TransportError};
use crate::headers::{AppleHeaderName, SafeHeaderName, SecretValue, SessionCredentials};
use crate::request::{Method, Request, RequestBody};

const GLOBAL: RequestScope = RequestScope::Session(Region::Global);
const CHINA: RequestScope = RequestScope::Session(Region::MainlandChina);
const COOKIE_FREE: RequestScope = RequestScope::CookieFree;

#[derive(Debug)]
struct RecordedRequest {
    method: http::Method,
    host: String,
    path_and_query: String,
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
                    host: r.host.clone(),
                    path_and_query: r.path_and_query.clone(),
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
                    host: request.host.clone(),
                    path_and_query: request.path_and_query.clone(),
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

fn synthetic_creds() -> Result<SessionCredentials, TransportError> {
    let apple_hdr = AppleHeaderName::parse("X-Apple-Synthetic-Token")?;
    SessionCredentials::new()
        .with_cookie(SecretValue::new("X-APPLE-WEBAUTH-TOKEN=fake-cookie-val")?)
        .with_authorization(SecretValue::new("Bearer fake-bearer-token")?)
        .with_apple_header(apple_hdr, SecretValue::new("fake-apple-hdr-val")?)
        .map(|c| c.with_region_origin(true))
}

#[tokio::test]
async fn valid_global_and_china_session_requests_deliver_expected_headers()
-> Result<(), Box<dyn std::error::Error>> {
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
        assert_eq!(
            h.get(http::header::COOKIE).and_then(|v| v.to_str().ok()),
            Some("X-APPLE-WEBAUTH-TOKEN=fake-cookie-val")
        );
        assert_eq!(
            h.get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer fake-bearer-token")
        );
        assert_eq!(
            h.get("x-apple-synthetic-token")
                .and_then(|v| v.to_str().ok()),
            Some("fake-apple-hdr-val")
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
async fn cookie_free_request_sends_no_credentials_and_rejects_credential_attachment()
-> Result<(), Box<dyn std::error::Error>> {
    let url = validate(
        "https://cvws.icloud-content.com/blob?sig=fake-signature-123",
        COOKIE_FREE,
    )?;

    // Rejects attaching credentials in CookieFree scope.
    let err = Request::get(url.clone())
        .credentials(synthetic_creds()?)
        .build()
        .err();
    assert_eq!(err, Some(TransportError::CredentialsNotAllowedInScope));

    // Succeeds without credentials and sends no cookie/auth/origin/referer.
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
    Ok(())
}

#[tokio::test]
async fn multi_hop_cross_origin_and_back_to_origin_never_recovers_session_headers()
-> Result<(), Box<dyn std::error::Error>> {
    let mock = Arc::new(MockExecutor::new(vec![
        // Hop 0 -> same-origin redirect (preserves session)
        redirect_response(StatusCode::FOUND, "/step2"),
        // Hop 1 -> cross-origin CDN redirect (permanently drops session)
        redirect_response(
            StatusCode::FOUND,
            "https://cvws.icloud-content.com/cdn?sig=fake",
        ),
        // Hop 2 -> redirects back to original account host (must stay CookieFree)
        redirect_response(StatusCode::FOUND, "https://p68-drivews.icloud.com/final"),
        // Hop 3 -> 200 OK
        ok_response(b"done"),
    ]));
    let transport = Transport::with_executor(TransportConfig::default(), mock.clone())?;
    let url = validate("https://p68-drivews.icloud.com/step1", GLOBAL)?;
    let req = Request::get(url)
        .header(SafeHeaderName::Accept, "application/octet-stream")?
        .header(SafeHeaderName::IfMatch, "\"etag-1\"")?
        .credentials(synthetic_creds()?)
        .build()?;

    let resp = transport.send(req).await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.redirects_followed(), 3);
    assert_eq!(resp.final_scope(), COOKIE_FREE);

    let recorded = mock.recorded();
    assert_eq!(recorded.len(), 4);

    // Hop 0 and Hop 1 (same origin) carry session headers + If-Match.
    for hop in [&recorded[0], &recorded[1]] {
        assert!(hop.headers.get(http::header::COOKIE).is_some());
        assert!(hop.headers.get(http::header::AUTHORIZATION).is_some());
        assert!(hop.headers.get("x-apple-synthetic-token").is_some());
        assert!(hop.headers.get(http::header::ORIGIN).is_some());
        assert!(hop.headers.get(http::header::REFERER).is_some());
        assert!(hop.headers.get(http::header::IF_MATCH).is_some());
        assert!(hop.headers.get(http::header::ACCEPT).is_some());
    }

    // Hop 2 (CDN) and Hop 3 (back to p68-drivews.icloud.com) MUST NOT carry session headers or If-Match.
    for hop in [&recorded[2], &recorded[3]] {
        assert!(hop.headers.get(http::header::COOKIE).is_none());
        assert!(hop.headers.get(http::header::AUTHORIZATION).is_none());
        assert!(hop.headers.get("x-apple-synthetic-token").is_none());
        assert!(hop.headers.get(http::header::ORIGIN).is_none());
        assert!(hop.headers.get(http::header::REFERER).is_none());
        assert!(hop.headers.get(http::header::IF_MATCH).is_none());
        // Cross-origin allowlisted header is preserved.
        assert_eq!(
            hop.headers
                .get(http::header::ACCEPT)
                .and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
    }
    Ok(())
}

#[tokio::test]
async fn redirect_limit_and_untrusted_locations_are_rejected()
-> Result<(), Box<dyn std::error::Error>> {
    // Exceeding 5 hops fails with Policy(RedirectLimit).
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

    // Untrusted, downgrade, userinfo, fragment, and bad-port redirect targets fail before hop 2.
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
        let req = Request::get(validate("https://p68-drivews.icloud.com/start", GLOBAL)?).build()?;
        assert_eq!(t.send(req).await.err(), Some(expected), "{location}");
        assert_eq!(m.recorded().len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn redirect_matrix_for_301_302_303_307_308_across_get_head_post()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. GET & HEAD follow 301/302/303/307/308 on both same-origin and cross-origin.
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

    // 2. POST on 301 / 302 is rejected (ambiguous method rewrite).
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

    // 3. POST on 303 converts to GET, drops body & Content-Type, and strips creds cross-origin.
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

    // 4. POST on 307/308: allowed same-origin (preserves method+body), blocked cross-origin.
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
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&handler);
                    async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    Ok(LocalTlsServer {
        addr,
        cert_der,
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
async fn tls_accepts_trusted_cert_and_rejects_untrusted_cert()
-> Result<(), Box<dyn std::error::Error>> {
    let server = spawn_local_tls_server(vec!["p68-drivews.icloud.com".to_owned()], |_req| async {
        http::Response::new(Full::new(Bytes::from_static(b"hello-tls")))
    })
    .await?;

    // 1. Trusted cert succeeds.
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

    // 2. Untrusted cert (empty root store) is rejected.
    let untrusted_transport =
        transport_for_local_tls(server.addr, None, TransportConfig::default())?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/ping", GLOBAL)?).build()?;
    let err = untrusted_transport.send(req).await.err();
    assert_eq!(err, Some(TransportError::TlsHandshakeFailed));
    assert_eq!(err.map(TransportError::code), Some(ErrorCode::Network));
    Ok(())
}

#[tokio::test]
async fn dns_connector_rejects_non_public_addresses_without_dialing()
-> Result<(), Box<dyn std::error::Error>> {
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
async fn tls_end_to_end_redirect_and_non_2xx_and_zero_length_responses()
-> Result<(), Box<dyn std::error::Error>> {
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
                    // Assert Cookie was stripped on cross-origin TLS redirect.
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

    // 1. End-to-end TLS redirect strips credentials.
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

    // 2. Zero-length 200 response.
    let req = Request::get(validate("https://p68-drivews.icloud.com/empty", GLOBAL)?).build()?;
    let resp = transport.send(req).await?;
    assert_eq!(resp.status(), 200);
    assert!(resp.read_bounded_bytes().await?.is_empty());

    // 3. Non-2xx response preserves status & error code classification.
    let req = Request::get(validate("https://p68-drivews.icloud.com/unauth", GLOBAL)?).build()?;
    let resp = transport.send(req).await?;
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.status_error_code(), Some(ErrorCode::AuthExpired));
    let err_body = resp.read_bounded_bytes().await?;
    assert_eq!(err_body, Bytes::from_static(b"{\"reason\":\"session_expired\"}"));
    Ok(())
}

#[tokio::test]
async fn bounded_limits_enforce_declared_chunked_gzip_and_truncated_streams()
-> Result<(), Box<dyn std::error::Error>> {
    let config = TransportConfig {
        limits: BodyLimits {
            max_request_bytes: 1024,
            max_response_bytes: 32,
            max_error_response_bytes: 16,
        },
        ..TransportConfig::default()
    };

    // 1. Excessive declared Content-Length is rejected immediately.
    let m1 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("100"));
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(Bytes::from_static(b"short"))]),
        })
    })]));
    let t1 = Transport::with_executor(config, m1)?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/big", GLOBAL)?).build()?;
    assert_eq!(t1.send(req).await.err(), Some(TransportError::ResponseTooLarge));

    // 2. Chunked / missing Content-Length oversized body is aborted mid-stream.
    let m2 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        Ok(WireResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: channel_body(vec![
                Ok(Bytes::from_static(&[b'a'; 20])),
                Ok(Bytes::from_static(&[b'b'; 20])),
            ]),
        })
    })]));
    let t2 = Transport::with_executor(config, m2)?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/chunked", GLOBAL)?).build()?;
    let resp = t2.send(req).await?;
    assert_eq!(
        resp.read_bounded_bytes().await.err(),
        Some(TransportError::ResponseTooLarge)
    );

    // 3. Gzip bomb: small compressed payload expanding past 32 bytes is rejected.
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&vec![b'Z'; 4096])?;
    let gzipped = Bytes::from(encoder.finish()?);
    let m3 = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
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
    let t3 = Transport::with_executor(config, m3)?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/gzip", GLOBAL)?).build()?;
    let resp = t3.send(req).await?;
    assert_eq!(
        resp.read_bounded_bytes().await.err(),
        Some(TransportError::ResponseTooLarge)
    );

    // 4. Truncated stream (EOF before declared Content-Length) returns StreamTruncated.
    let m4 = Arc::new(MockExecutor::new(vec![Box::new(|_| {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("20"));
        Ok(WireResponse {
            status: StatusCode::OK,
            headers,
            body: channel_body(vec![Ok(Bytes::from_static(b"only-10-by"))]),
        })
    })]));
    let t4 = Transport::with_executor(config, m4)?;
    let req = Request::get(validate("https://p68-drivews.icloud.com/trunc", GLOBAL)?).build()?;
    let resp = t4.send(req).await?;
    assert_eq!(
        resp.read_bounded_bytes().await.err(),
        Some(TransportError::StreamTruncated)
    );
    Ok(())
}

#[tokio::test]
async fn cancellation_aborts_before_headers_and_during_body_streaming()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Cancellation before headers (slow local TLS server).
    let server = spawn_local_tls_server(vec!["p68-drivews.icloud.com".to_owned()], |_req| async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        http::Response::new(Full::new(Bytes::from_static(b"late")))
    })
    .await?;

    let transport = transport_for_local_tls(
        server.addr,
        Some(server.cert_der.clone()),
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

    // 2. Cancellation during incremental body streaming.
    let (tx, rx) = mpsc::channel(2);
    let m = Arc::new(MockExecutor::new(vec![Box::new(move |_| {
        Ok(WireResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: BodySource::Channel(rx),
        })
    })]));
    let t = Transport::with_executor(TransportConfig::default(), m)?;
    let body_cancel = CancellationToken::new();
    let req = Request::get(validate("https://p68-drivews.icloud.com/stream", GLOBAL)?)
        .cancellation(body_cancel.clone())
        .build()?;

    let mut stream = t.send(req).await?.into_stream();
    tx.send(Ok(Bytes::from_static(b"chunk1"))).await?;
    assert_eq!(stream.next_chunk().await?, Some(Bytes::from_static(b"chunk1")));

    body_cancel.cancel();
    assert_eq!(
        stream.next_chunk().await.err(),
        Some(TransportError::Cancelled)
    );
    // Keep sender alive until after cancel assertion so EOF is not the cause.
    drop(tx);
    Ok(())
}

#[tokio::test]
async fn response_header_timeout_is_bounded_and_structured()
-> Result<(), Box<dyn std::error::Error>> {
    let server = spawn_local_tls_server(vec!["p68-drivews.icloud.com".to_owned()], |_req| async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        http::Response::new(Full::new(Bytes::from_static(b"late")))
    })
    .await?;

    let transport = transport_for_local_tls(
        server.addr,
        Some(server.cert_der.clone()),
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
    let err = transport.send(req).await.err();
    assert_eq!(
        err,
        Some(TransportError::Timeout(TimeoutStage::ResponseHeaders))
    );
    assert_eq!(err.map(TransportError::code), Some(ErrorCode::Timeout));
    Ok(())
}
