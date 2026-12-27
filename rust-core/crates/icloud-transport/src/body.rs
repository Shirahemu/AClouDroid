//! Bounded incremental response streaming and convenience byte reading.
//!
//! Size limits are enforced on both declared `Content-Length` and actual bytes read,
//! including decompressed bytes for `Content-Encoding: gzip`, without unbounded allocation.

use std::fmt;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use flate2::write::GzDecoder;
use http::HeaderMap;
use http_body_util::BodyExt;
use icloud_policy::RequestScope;
use icloud_types::{ErrorCode, classify_http_status};
use tokio::time::Instant;

use crate::cancel::CancellationToken;
use crate::error::{TimeoutStage, TransportError};
use crate::headers::SecretValue;

const INITIAL_READ_CAP_LIMIT: usize = 64 * 1024;
const MIN_COMPRESSED_WIRE_CAP: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ContentEncoding {
    Identity,
    Gzip,
}

impl ContentEncoding {
    pub(crate) fn from_headers(headers: &HeaderMap) -> Result<Self, TransportError> {
        let mut encoding: Option<Self> = None;
        for val in headers.get_all(http::header::CONTENT_ENCODING) {
            let Ok(raw) = val.to_str() else {
                return Err(TransportError::UnsupportedEncoding);
            };
            for part in raw.split(',') {
                let token = part.trim().to_ascii_lowercase();
                if token.is_empty() || token == "identity" {
                    continue;
                }
                if token == "gzip" {
                    if encoding.is_some() {
                        // Reject chained encodings (e.g. "gzip, gzip").
                        return Err(TransportError::UnsupportedEncoding);
                    }
                    encoding = Some(Self::Gzip);
                } else {
                    return Err(TransportError::UnsupportedEncoding);
                }
            }
        }
        Ok(encoding.unwrap_or(Self::Identity))
    }
}

pub(crate) fn parse_content_length(headers: &HeaderMap) -> Result<Option<u64>, TransportError> {
    let mut parsed: Option<u64> = None;
    for val in headers.get_all(http::header::CONTENT_LENGTH) {
        let Ok(raw) = val.to_str() else {
            return Err(TransportError::ProtocolError);
        };
        let len = raw
            .trim()
            .parse::<u64>()
            .map_err(|_| TransportError::ProtocolError)?;
        if let Some(prev) = parsed {
            if prev != len {
                return Err(TransportError::ProtocolError);
            }
        }
        parsed = Some(len);
    }
    Ok(parsed)
}

pub(crate) enum BodySource {
    Incoming(hyper::body::Incoming),
    #[cfg(test)]
    Channel(tokio::sync::mpsc::Receiver<Result<Bytes, TransportError>>),
}

struct LimitedVecWriter {
    buf: Vec<u8>,
    remaining: u64,
    exceeded: Arc<AtomicBool>,
}

impl LimitedVecWriter {
    fn new(limit: u64, exceeded: Arc<AtomicBool>) -> Self {
        Self {
            buf: Vec::new(),
            remaining: limit,
            exceeded,
        }
    }
}

impl Write for LimitedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let len = data.len() as u64;
        if len > self.remaining {
            self.exceeded.store(true, Ordering::Relaxed);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed response exceeded limit",
            ));
        }
        self.remaining -= len;
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Sanitized response metadata.
///
/// `Debug` redacts `set_cookies` so session tokens are never formatted into diagnostics.
pub struct ResponseHead {
    status: u16,
    final_scope: RequestScope,
    redirects_followed: usize,
    content_type: Option<String>,
    content_length: Option<u64>,
    etag: Option<String>,
    set_cookies: Vec<SecretValue>,
}

impl ResponseHead {
    pub(crate) fn from_http(
        status: u16,
        headers: &HeaderMap,
        final_scope: RequestScope,
        redirects_followed: usize,
        content_length: Option<u64>,
    ) -> Self {
        let content_type = headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let etag = headers
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let mut set_cookies = Vec::new();
        if matches!(final_scope, RequestScope::Session(_)) {
            for val in headers.get_all(http::header::SET_COOKIE) {
                if let Ok(s) = val.to_str() {
                    if let Ok(secret) = SecretValue::new(s) {
                        set_cookies.push(secret);
                    }
                }
            }
        }

        Self {
            status,
            final_scope,
            redirects_followed,
            content_type,
            content_length,
            etag,
            set_cookies,
        }
    }

    /// Raw HTTP status code (non-2xx responses are preserved for service classification).
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Maps non-2xx HTTP status codes using [`icloud_types::classify_http_status`].
    pub const fn status_error_code(&self) -> Option<ErrorCode> {
        classify_http_status(self.status)
    }

    /// Effective scope of the final hop after any validated redirects.
    pub const fn final_scope(&self) -> RequestScope {
        self.final_scope
    }

    /// Number of redirects actually followed to reach this response.
    pub const fn redirects_followed(&self) -> usize {
        self.redirects_followed
    }

    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    pub const fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    pub fn etag(&self) -> Option<&str> {
        self.etag.as_deref()
    }

    /// Raw `Set-Cookie` values from a `Session`-scoped response (always empty in `CookieFree`
    /// scope). The transport never stores or automatically replays cookies.
    pub fn set_cookies(&self) -> &[SecretValue] {
        &self.set_cookies
    }
}

impl fmt::Debug for ResponseHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseHead")
            .field("status", &self.status)
            .field("final_scope", &self.final_scope)
            .field("redirects_followed", &self.redirects_followed)
            .field("content_type", &self.content_type)
            .field("content_length", &self.content_length)
            .field("set_cookie_count", &self.set_cookies.len())
            .finish()
    }
}

/// Completed HTTP response headers paired with a bounded body stream.
pub struct Response {
    head: ResponseHead,
    stream: BoundedResponseStream,
}

impl Response {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        head: ResponseHead,
        source: BodySource,
        encoding: ContentEncoding,
        max_bytes: u64,
        is_head: bool,
        body_idle_timeout: Duration,
        total_deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<Self, TransportError> {
        let max_compressed_bytes = max_bytes.saturating_add(1024).max(MIN_COMPRESSED_WIRE_CAP);

        if !is_head {
            if let Some(declared) = head.content_length() {
                let limit = match encoding {
                    ContentEncoding::Identity => max_bytes,
                    ContentEncoding::Gzip => max_compressed_bytes,
                };
                if declared > limit {
                    drop(source);
                    return Err(TransportError::ResponseTooLarge);
                }
            }
        }

        let gzip_exceeded = Arc::new(AtomicBool::new(false));
        let gzip_decoder = match encoding {
            ContentEncoding::Identity => None,
            ContentEncoding::Gzip => Some(GzDecoder::new(LimitedVecWriter::new(
                max_bytes,
                Arc::clone(&gzip_exceeded),
            ))),
        };

        let stream = BoundedResponseStream {
            source: Some(source),
            encoding,
            gzip_decoder,
            gzip_exceeded,
            max_bytes,
            max_compressed_bytes,
            delivered_bytes: 0,
            wire_bytes: 0,
            declared_content_length: head.content_length(),
            is_head,
            body_idle_timeout,
            total_deadline,
            cancel,
        };

        Ok(Self { head, stream })
    }

    pub fn head(&self) -> &ResponseHead {
        &self.head
    }

    pub const fn status(&self) -> u16 {
        self.head.status()
    }

    pub const fn status_error_code(&self) -> Option<ErrorCode> {
        self.head.status_error_code()
    }

    pub const fn final_scope(&self) -> RequestScope {
        self.head.final_scope()
    }

    pub const fn redirects_followed(&self) -> usize {
        self.head.redirects_followed()
    }

    pub fn content_type(&self) -> Option<&str> {
        self.head.content_type()
    }

    pub const fn content_length(&self) -> Option<u64> {
        self.head.content_length()
    }

    pub fn set_cookies(&self) -> &[SecretValue] {
        self.head.set_cookies()
    }

    /// Splits this response into its metadata and an incremental bounded stream suitable
    /// for media downloads without buffering the entire payload in memory.
    pub fn into_parts(self) -> (ResponseHead, BoundedResponseStream) {
        (self.head, self.stream)
    }

    /// Consumes the response and returns the incremental bounded body stream.
    pub fn into_stream(self) -> BoundedResponseStream {
        self.stream
    }

    /// Convenience helper for bounded JSON or small API responses.
    ///
    /// Reads all chunks up to the configured response size bound, refusing unbounded
    /// pre-allocation even if a server advertises a large `Content-Length`.
    pub async fn read_bounded_bytes(mut self) -> Result<Bytes, TransportError> {
        let initial_cap = self
            .head
            .content_length()
            .unwrap_or(0)
            .min(self.stream.max_bytes)
            .min(INITIAL_READ_CAP_LIMIT as u64) as usize;
        let mut buf = Vec::with_capacity(initial_cap);
        while let Some(chunk) = self.stream.next_chunk().await? {
            buf.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(buf))
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("head", &self.head)
            .finish_non_exhaustive()
    }
}

/// Incremental bounded response stream.
///
/// Drops the underlying network stream immediately on cancellation, timeout, size-limit
/// breach, or protocol error. Callers writing to disk must treat any bytes received before
/// `Ok(None)` as partial data and commit via a caller-owned temporary file + atomic rename.
pub struct BoundedResponseStream {
    source: Option<BodySource>,
    encoding: ContentEncoding,
    gzip_decoder: Option<GzDecoder<LimitedVecWriter>>,
    gzip_exceeded: Arc<AtomicBool>,
    max_bytes: u64,
    max_compressed_bytes: u64,
    delivered_bytes: u64,
    wire_bytes: u64,
    declared_content_length: Option<u64>,
    is_head: bool,
    body_idle_timeout: Duration,
    total_deadline: Instant,
    cancel: CancellationToken,
}

impl BoundedResponseStream {
    /// Returns the total number of payload bytes delivered to the caller so far.
    pub const fn bytes_delivered(&self) -> u64 {
        self.delivered_bytes
    }

    /// Reads the next bounded chunk, returning `Ok(None)` cleanly on verified EOF.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        loop {
            if self.cancel.is_cancelled() {
                self.abort();
                return Err(TransportError::Cancelled);
            }
            if self.source.is_none() {
                return Ok(None);
            }

            let raw_next = self.read_next_wire_frame().await?;
            match raw_next {
                Some(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.wire_bytes = self.wire_bytes.saturating_add(chunk.len() as u64);
                    match self.encoding {
                        ContentEncoding::Identity => {
                            let next_total = self.delivered_bytes.saturating_add(chunk.len() as u64);
                            if next_total > self.max_bytes {
                                self.abort();
                                return Err(TransportError::ResponseTooLarge);
                            }
                            self.delivered_bytes = next_total;
                            return Ok(Some(chunk));
                        }
                        ContentEncoding::Gzip => {
                            if self.wire_bytes > self.max_compressed_bytes {
                                self.abort();
                                return Err(TransportError::ResponseTooLarge);
                            }
                            let Some(decoder) = self.gzip_decoder.as_mut() else {
                                self.abort();
                                return Err(TransportError::ProtocolError);
                            };
                            if decoder.write_all(&chunk).is_err() {
                                let exceeded = self.gzip_exceeded.load(Ordering::Relaxed);
                                self.abort();
                                return Err(if exceeded {
                                    TransportError::ResponseTooLarge
                                } else {
                                    TransportError::ProtocolError
                                });
                            }
                            let out = std::mem::take(&mut decoder.get_mut().buf);
                            if !out.is_empty() {
                                self.delivered_bytes =
                                    self.delivered_bytes.saturating_add(out.len() as u64);
                                return Ok(Some(Bytes::from(out)));
                            }
                        }
                    }
                }
                None => {
                    if !self.is_head {
                        if let Some(expected) = self.declared_content_length {
                            if self.wire_bytes < expected {
                                self.abort();
                                return Err(TransportError::StreamTruncated);
                            }
                        }
                    }
                    self.source = None;
                    if self.encoding == ContentEncoding::Gzip {
                        if self.wire_bytes == 0 {
                            self.gzip_decoder = None;
                            return Ok(None);
                        }
                        let Some(decoder) = self.gzip_decoder.take() else {
                            return Ok(None);
                        };
                        match decoder.finish() {
                            Ok(writer) => {
                                if !writer.buf.is_empty() {
                                    self.delivered_bytes = self
                                        .delivered_bytes
                                        .saturating_add(writer.buf.len() as u64);
                                    return Ok(Some(Bytes::from(writer.buf)));
                                }
                                return Ok(None);
                            }
                            Err(_) => {
                                let exceeded = self.gzip_exceeded.load(Ordering::Relaxed);
                                self.abort();
                                return Err(if exceeded {
                                    TransportError::ResponseTooLarge
                                } else {
                                    TransportError::StreamTruncated
                                });
                            }
                        }
                    }
                    return Ok(None);
                }
            }
        }
    }

    async fn read_next_wire_frame(&mut self) -> Result<Option<Bytes>, TransportError> {
        let now = Instant::now();
        if now >= self.total_deadline {
            self.abort();
            return Err(TransportError::Timeout(TimeoutStage::Total));
        }
        let remaining_total = self.total_deadline.saturating_duration_since(now);
        let (wait_dur, timeout_stage) = if remaining_total < self.body_idle_timeout {
            (remaining_total, TimeoutStage::Total)
        } else {
            (self.body_idle_timeout, TimeoutStage::BodyIdle)
        };

        let Some(source) = self.source.as_mut() else {
            return Ok(None);
        };

        let cancel = self.cancel.clone();
        let next_fut = async {
            match source {
                BodySource::Incoming(incoming) => loop {
                    match incoming.frame().await {
                        Some(Ok(frame)) => {
                            if let Ok(data) = frame.into_data() {
                                return Ok(Some(data));
                            }
                            // Ignore trailing headers frames.
                        }
                        Some(Err(_)) => return Err(TransportError::StreamTruncated),
                        None => return Ok(None),
                    }
                },
                #[cfg(test)]
                BodySource::Channel(rx) => match rx.recv().await {
                    Some(Ok(bytes)) => Ok(Some(bytes)),
                    Some(Err(err)) => Err(err),
                    None => Ok(None),
                },
            }
        };

        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                self.abort();
                Err(TransportError::Cancelled)
            }
            res = tokio::time::timeout(wait_dur, next_fut) => {
                match res {
                    Ok(Ok(frame)) => Ok(frame),
                    Ok(Err(err)) => {
                        self.abort();
                        Err(err)
                    }
                    Err(_) => {
                        self.abort();
                        Err(TransportError::Timeout(timeout_stage))
                    }
                }
            }
        }
    }

    fn abort(&mut self) {
        self.source = None;
        self.gzip_decoder = None;
    }
}

impl Drop for BoundedResponseStream {
    fn drop(&mut self) {
        self.abort();
    }
}
