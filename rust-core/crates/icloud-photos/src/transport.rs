//! Injected authenticated transport boundary and production `icloud-transport` adapter.
//!
//! Production callers use [`IcloudTransportAdapter`], which wraps an accepted
//! [`icloud_transport::Transport`] and a [`CredentialProvider`]. Test doubles live
//! exclusively under `#[cfg(test)]` or integration tests.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use icloud_policy::{RequestScope, ValidatedUrl};
use icloud_transport::{
    BoundedResponseStream, CancellationToken, ContentRange, Request, RequestBody,
    ResponseEncodingPolicy, SafeHeaderName, Transport,
};

use crate::config::{SignedMediaUrl, validate_read_only_photos_api_url};
use crate::credentials::CredentialProvider;
use crate::error::PhotosError;

/// Object-safe boxed future alias used by [`PhotosTransport`] and [`MediaChunkStream`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Validated inclusive/open-ended byte range for CDN media retrieval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteRange {
    start: u64,
    end_inclusive: Option<u64>,
}

impl ByteRange {
    /// Creates a range `bytes={start}-{end_inclusive}` (rejects `end_inclusive < start`).
    pub fn inclusive(start: u64, end_inclusive: u64) -> Result<Self, PhotosError> {
        if end_inclusive < start {
            return Err(PhotosError::InvalidInput("byte range end is before start"));
        }
        Ok(Self {
            start,
            end_inclusive: Some(end_inclusive),
        })
    }

    /// Creates an open-ended range `bytes={start}-`.
    pub const fn from(start: u64) -> Self {
        Self {
            start,
            end_inclusive: None,
        }
    }

    pub const fn start(self) -> u64 {
        self.start
    }

    pub const fn end_inclusive(self) -> Option<u64> {
        self.end_inclusive
    }

    /// Formats the RFC 9110 `Range` header value.
    pub fn to_header_value(self) -> String {
        match self.end_inclusive {
            Some(end) => format!("bytes={}-{end}", self.start),
            None => format!("bytes={}-", self.start),
        }
    }
}

/// Validated CloudKit JSON API request passed across the [`PhotosTransport`] boundary.
///
/// `Debug` omits raw body bytes and URL query strings.
pub struct ApiRequest {
    pub url: ValidatedUrl,
    pub body: Bytes,
    pub user_agent: String,
    pub max_response_bytes: u64,
    pub cancel: CancellationToken,
}

impl fmt::Debug for ApiRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiRequest")
            .field("url", &self.url)
            .field("body_len", &self.body.len())
            .field("max_response_bytes", &self.max_response_bytes)
            .field("cancel", &self.cancel)
            .finish()
    }
}

/// Bounded CloudKit JSON API response returned by [`PhotosTransport::send_json`].
pub struct ApiResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub retry_after_secs: Option<u64>,
    pub body: Bytes,
}

impl fmt::Debug for ApiResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiResponse")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("retry_after_secs", &self.retry_after_secs)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Validated `CookieFree` signed CDN media request.
///
/// Always uses `ResponseEncodingPolicy::IdentityOnly` and never carries session credentials.
pub struct MediaRequest {
    pub url: SignedMediaUrl,
    pub range: Option<ByteRange>,
    pub max_response_bytes: u64,
    pub cancel: CancellationToken,
}

impl fmt::Debug for MediaRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaRequest")
            .field("url", &self.url)
            .field("range", &self.range)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("cancel", &self.cancel)
            .finish()
    }
}

/// Incremental bounded media chunk stream.
pub trait MediaChunkStream: Send {
    /// Returns `Ok(Some(chunk))` for data, `Ok(None)` only on verified EOF,
    /// or `Err(...)` on cancellation, timeout, truncation, or size-limit breach.
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, PhotosError>>;
}

/// Wrapper adapting [`icloud_transport::BoundedResponseStream`] to [`MediaChunkStream`].
pub struct TransportMediaStream {
    inner: BoundedResponseStream,
}

impl TransportMediaStream {
    pub fn new(inner: BoundedResponseStream) -> Self {
        Self { inner }
    }
}

impl MediaChunkStream for TransportMediaStream {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, PhotosError>> {
        Box::pin(async move { self.inner.next_chunk().await.map_err(PhotosError::from) })
    }
}

/// Streaming media response metadata and chunk reader.
pub struct MediaStreamResponse {
    pub status: u16,
    pub final_scope: RequestScope,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub content_range: Option<ContentRange>,
    pub retry_after_secs: Option<u64>,
    pub stream: Box<dyn MediaChunkStream>,
}

impl fmt::Debug for MediaStreamResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaStreamResponse")
            .field("status", &self.status)
            .field("final_scope", &self.final_scope)
            .field("content_type", &self.content_type)
            .field("content_length", &self.content_length)
            .field("content_range", &self.content_range)
            .field("retry_after_secs", &self.retry_after_secs)
            .finish_non_exhaustive()
    }
}

/// Injected transport boundary for [`crate::PhotosService`].
pub trait PhotosTransport: Send + Sync {
    fn send_json(&self, req: ApiRequest) -> BoxFuture<'_, Result<ApiResponse, PhotosError>>;

    fn send_media(
        &self,
        req: MediaRequest,
    ) -> BoxFuture<'_, Result<MediaStreamResponse, PhotosError>>;
}

/// Production [`PhotosTransport`] adapter consuming [`icloud_transport::Transport`],
/// [`icloud_policy`], and an injected [`CredentialProvider`].
///
/// - Enforces `RequestScope::Session(region)` on JSON API requests and attaches
///   per-request credentials (with canonical regional `Origin`/`Referer`).
/// - Enforces `RequestScope::CookieFree` and `ResponseEncodingPolicy::IdentityOnly`
///   on signed CDN media downloads, with zero session credentials.
pub struct IcloudTransportAdapter {
    transport: Arc<Transport>,
    credentials: Arc<dyn CredentialProvider>,
}

impl IcloudTransportAdapter {
    pub fn new(transport: Arc<Transport>, credentials: Arc<dyn CredentialProvider>) -> Self {
        Self {
            transport,
            credentials,
        }
    }

    /// Projects typed metadata from an `icloud-transport` JSON API response into [`ApiResponse`].
    pub fn project_api_response(
        status: u16,
        content_type: Option<String>,
        retry_after: Option<Duration>,
        body: Bytes,
    ) -> ApiResponse {
        ApiResponse {
            status,
            content_type,
            retry_after_secs: retry_after.map(|d| d.as_secs()),
            body,
        }
    }

    /// Projects typed metadata from an `icloud-transport` media response into [`MediaStreamResponse`].
    pub fn project_media_response(
        status: u16,
        final_scope: RequestScope,
        content_type: Option<String>,
        content_length: Option<u64>,
        content_range: Option<ContentRange>,
        retry_after: Option<Duration>,
        stream: Box<dyn MediaChunkStream>,
    ) -> MediaStreamResponse {
        MediaStreamResponse {
            status,
            final_scope,
            content_type,
            content_length,
            content_range,
            retry_after_secs: retry_after.map(|d| d.as_secs()),
            stream,
        }
    }
}

impl fmt::Debug for IcloudTransportAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IcloudTransportAdapter")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl PhotosTransport for IcloudTransportAdapter {
    fn send_json(&self, req: ApiRequest) -> BoxFuture<'_, Result<ApiResponse, PhotosError>> {
        Box::pin(async move {
            // Defensively enforce supported read-only Photos endpoint path and scoped
            // CloudKit origin BEFORE requesting session credentials.
            let region = validate_read_only_photos_api_url(&req.url)?;
            let creds = self.credentials.session_credentials(region)?;
            let transport_req = Request::post(req.url)
                .header(SafeHeaderName::UserAgent, req.user_agent)?
                .header(SafeHeaderName::Accept, "*/*")?
                .credentials(creds)
                .body(RequestBody::json(req.body))
                .max_response_bytes(req.max_response_bytes)?
                .encoding_policy(ResponseEncodingPolicy::AllowGzip)
                .cancellation(req.cancel)
                .build()?;

            let response = self.transport.send(transport_req).await?;
            let status = response.status();
            let content_type = response.content_type().map(str::to_owned);
            let retry_after = response.retry_after();
            let body = response.read_bounded_bytes().await?;

            Ok(Self::project_api_response(
                status,
                content_type,
                retry_after,
                body,
            ))
        })
    }

    fn send_media(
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
            let response = self.transport.send(transport_req).await?;
            let (head, stream) = response.into_parts();

            Ok(Self::project_media_response(
                head.status(),
                head.final_scope(),
                head.content_type().map(str::to_owned),
                head.content_length(),
                head.content_range(),
                head.retry_after(),
                Box::new(TransportMediaStream::new(stream)),
            ))
        })
    }
}
