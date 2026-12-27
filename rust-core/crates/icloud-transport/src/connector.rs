//! Pinned-DNS TLS connector and internal HTTP wire execution.
//!
//! Production always uses `rustls` (TLS 1.2/1.3, `aws-lc-rs` provider) with `webpki-roots`
//! and the pinned [`SystemDnsResolver`]. No ambient HTTP proxies, certificate verification
//! bypasses, or unvalidated target overrides are supported.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use http_body_util::Full;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::body::BodySource;
use crate::cancel::CancellationToken;
use crate::config::TimeoutConfig;
use crate::dns::{DnsResolver, SystemDnsResolver};
use crate::error::{TimeoutStage, TransportError};

const MAX_CONNECT_CANDIDATES: usize = 8;

/// Aborts the background HTTP connection driver task as soon as the guard is dropped,
/// ensuring underlying TLS/TCP sockets close promptly on cancellation, timeout, or drop.
pub(crate) struct ConnGuard {
    handle: JoinHandle<()>,
}

impl ConnGuard {
    fn new(handle: JoinHandle<()>) -> Self {
        Self { handle }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub(crate) struct WireRequest {
    pub(crate) method: http::Method,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path_and_query: String,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
}

pub(crate) struct WireResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: BodySource,
}

pub(crate) type ExecuteFuture<'a> =
    Pin<Box<dyn Future<Output = Result<WireResponse, TransportError>> + Send + 'a>>;

pub(crate) trait HttpExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        request: WireRequest,
        timeouts: TimeoutConfig,
        total_deadline: Instant,
        cancel: CancellationToken,
    ) -> ExecuteFuture<'a>;
}

pub(crate) struct ValidatedConnector {
    tls: TlsConnector,
    resolver: Arc<dyn DnsResolver>,
}

impl ValidatedConnector {
    pub(crate) fn new_production() -> Result<Self, TransportError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots_and_resolver(roots, Arc::new(SystemDnsResolver))
    }

    pub(crate) fn with_roots_and_resolver(
        roots: RootCertStore,
        resolver: Arc<dyn DnsResolver>,
    ) -> Result<Self, TransportError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| TransportError::TlsHandshakeFailed)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            tls: TlsConnector::from(Arc::new(tls_config)),
            resolver,
        })
    }
}

impl HttpExecutor for ValidatedConnector {
    fn execute<'a>(
        &'a self,
        request: WireRequest,
        timeouts: TimeoutConfig,
        total_deadline: Instant,
        cancel: CancellationToken,
    ) -> ExecuteFuture<'a> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(TransportError::Cancelled);
            }

            // 1. Resolve DNS once and pin to validated addresses.
            let addrs = race_timeout_cancel(
                self.resolver.resolve(&request.host, request.port),
                timeouts.dns,
                TimeoutStage::Dns,
                total_deadline,
                &cancel,
            )
            .await??;

            // 2. Dial the pinned SocketAddr directly (no second DNS lookup).
            let mut tcp_stream = None;
            let mut last_err = TransportError::ConnectFailed;
            for addr in addrs.into_iter().take(MAX_CONNECT_CANDIDATES) {
                match race_timeout_cancel(
                    TcpStream::connect(addr),
                    timeouts.connect,
                    TimeoutStage::Connect,
                    total_deadline,
                    &cancel,
                )
                .await
                {
                    Ok(Ok(stream)) => {
                        let _ = stream.set_nodelay(true);
                        tcp_stream = Some(stream);
                        break;
                    }
                    Ok(Err(_)) => {
                        last_err = TransportError::ConnectFailed;
                    }
                    Err(err @ TransportError::Cancelled) => return Err(err),
                    Err(err @ TransportError::Timeout(TimeoutStage::Total)) => return Err(err),
                    Err(err) => {
                        last_err = err;
                    }
                }
            }
            let tcp_stream = tcp_stream.ok_or(last_err)?;

            // 3. Explicit TLS 1.2/1.3 handshake with SNI set to the validated hostname.
            let server_name = ServerName::try_from(request.host.clone())
                .map_err(|_| TransportError::TlsHandshakeFailed)?;
            let tls_stream = race_timeout_cancel(
                self.tls.connect(server_name, tcp_stream),
                timeouts.tls_handshake,
                TimeoutStage::TlsHandshake,
                total_deadline,
                &cancel,
            )
            .await?
            .map_err(|_| TransportError::TlsHandshakeFailed)?;

            let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            let io = TokioIo::new(tls_stream);

            // 4. Send HTTP request over HTTP/2 or HTTP/1.1 with bounded header timeout.
            // `conn_guard` aborts the connection driver task on cancellation, timeout, or drop.
            if negotiated_h2 {
                let (mut sender, conn) = race_timeout_cancel(
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), io),
                    timeouts.response_headers,
                    TimeoutStage::ResponseHeaders,
                    total_deadline,
                    &cancel,
                )
                .await?
                .map_err(|_| TransportError::ProtocolError)?;

                let conn_guard = ConnGuard::new(tokio::spawn(async move {
                    let _ = conn.await;
                }));

                let http_req = build_hyper_request(request, true)?;
                let resp = race_timeout_cancel(
                    sender.send_request(http_req),
                    timeouts.response_headers,
                    TimeoutStage::ResponseHeaders,
                    total_deadline,
                    &cancel,
                )
                .await?
                .map_err(|_| TransportError::ProtocolError)?;

                let (parts, body) = resp.into_parts();
                Ok(WireResponse {
                    status: parts.status,
                    headers: parts.headers,
                    body: BodySource::Incoming {
                        body,
                        _conn_guard: conn_guard,
                    },
                })
            } else {
                let (mut sender, conn) = race_timeout_cancel(
                    hyper::client::conn::http1::handshake(io),
                    timeouts.response_headers,
                    TimeoutStage::ResponseHeaders,
                    total_deadline,
                    &cancel,
                )
                .await?
                .map_err(|_| TransportError::ProtocolError)?;

                let conn_guard = ConnGuard::new(tokio::spawn(async move {
                    let _ = conn.await;
                }));

                let http_req = build_hyper_request(request, false)?;
                let resp = race_timeout_cancel(
                    sender.send_request(http_req),
                    timeouts.response_headers,
                    TimeoutStage::ResponseHeaders,
                    total_deadline,
                    &cancel,
                )
                .await?
                .map_err(|_| TransportError::ProtocolError)?;

                let (parts, body) = resp.into_parts();
                Ok(WireResponse {
                    status: parts.status,
                    headers: parts.headers,
                    body: BodySource::Incoming {
                        body,
                        _conn_guard: conn_guard,
                    },
                })
            }
        })
    }
}

fn build_hyper_request(
    req: WireRequest,
    is_h2: bool,
) -> Result<http::Request<Full<Bytes>>, TransportError> {
    let uri = if is_h2 {
        format!("https://{}{}", req.host, req.path_and_query)
    } else {
        req.path_and_query
    };

    let mut builder = http::Request::builder().method(req.method).uri(uri);

    if let Some(headers_mut) = builder.headers_mut() {
        for (name, value) in &req.headers {
            headers_mut.append(name.clone(), value.clone());
        }
        if !is_h2 {
            let host_val =
                HeaderValue::from_str(&req.host).map_err(|_| TransportError::InvalidHeader)?;
            headers_mut.insert(HeaderName::from_static("host"), host_val);
        }
    }

    builder
        .body(Full::new(req.body))
        .map_err(|_| TransportError::ProtocolError)
}

pub(crate) async fn race_timeout_cancel<F, T>(
    fut: F,
    stage_timeout: Duration,
    stage: TimeoutStage,
    total_deadline: Instant,
    cancel: &CancellationToken,
) -> Result<T, TransportError>
where
    F: Future<Output = T>,
{
    if cancel.is_cancelled() {
        return Err(TransportError::Cancelled);
    }
    let now = Instant::now();
    if now >= total_deadline {
        return Err(TransportError::Timeout(TimeoutStage::Total));
    }
    let remaining_total = total_deadline.saturating_duration_since(now);
    let (limit, effective_stage) = if remaining_total < stage_timeout {
        (remaining_total, TimeoutStage::Total)
    } else {
        (stage_timeout, stage)
    };

    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(TransportError::Cancelled),
        res = tokio::time::timeout(limit, fut) => {
            res.map_err(|_| TransportError::Timeout(effective_stage))
        }
    }
}
