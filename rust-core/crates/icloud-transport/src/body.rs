//! Bounded incremental response streaming and convenience byte reading.
//!
//! Size limits are enforced on both declared `Content-Length` and actual bytes read,
//! including decompressed bytes for `Content-Encoding: gzip`, with bounded decompression
//! working memory and persistent terminal failure states.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, BufRead, ErrorKind, Read};
use std::time::Duration;

use bytes::Bytes;
use flate2::bufread::GzDecoder;
use http::HeaderMap;
use http_body_util::BodyExt;
use icloud_policy::RequestScope;
use icloud_types::{ErrorCode, classify_http_status};
use tokio::time::Instant;

use crate::auth::AuthResponseHeaders;
use crate::cancel::CancellationToken;
use crate::connector::ConnGuard;
use crate::error::{TimeoutStage, TransportError};
use crate::headers::SecretValue;

const INITIAL_READ_CAP_LIMIT: usize = 64 * 1024;
const MIN_COMPRESSED_WIRE_CAP: u64 = 64 * 1024;
const DECOMPRESS_CHUNK_CAP: usize = 16 * 1024;
const GZIP_HEADER_PREBUFFER: usize = 256;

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

/// Upper bound for parsed `Retry-After` delta-seconds values (24 hours).
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(86_400);

/// Validated RFC 9110 `Content-Range: bytes <start>-<end>/<total|*>` header value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContentRange {
    start: u64,
    end_inclusive: u64,
    total_length: Option<u64>,
}

impl ContentRange {
    /// Parses a single `Content-Range` byte-range value (`bytes <start>-<end>/<total|*>`).
    ///
    /// Rejects non-`bytes` units, unsatisfied ranges (`bytes */<len>`), `start > end`,
    /// `end >= total`, zero totals, signed/non-digit numbers, and length overflow.
    pub fn parse(raw: &str) -> Result<Self, TransportError> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("bytes ")
            .ok_or(TransportError::ProtocolError)?;
        let (range_part, total_part) = rest.split_once('/').ok_or(TransportError::ProtocolError)?;
        let (start_str, end_str) = range_part
            .split_once('-')
            .ok_or(TransportError::ProtocolError)?;

        let start = parse_strict_u64(start_str)?;
        let end_inclusive = parse_strict_u64(end_str)?;
        if start > end_inclusive {
            return Err(TransportError::ProtocolError);
        }
        // Ensure `(end_inclusive - start) + 1` does not overflow `u64`.
        end_inclusive
            .checked_sub(start)
            .and_then(|d| d.checked_add(1))
            .ok_or(TransportError::ProtocolError)?;

        let total_length = if total_part == "*" {
            None
        } else {
            let total = parse_strict_u64(total_part)?;
            if total == 0 || end_inclusive >= total {
                return Err(TransportError::ProtocolError);
            }
            Some(total)
        };

        Ok(Self {
            start,
            end_inclusive,
            total_length,
        })
    }

    pub const fn start(self) -> u64 {
        self.start
    }

    pub const fn end_inclusive(self) -> u64 {
        self.end_inclusive
    }

    pub const fn total_length(self) -> Option<u64> {
        self.total_length
    }

    /// Checked byte length of this inclusive range (`(end - start) + 1`).
    pub fn len(self) -> Option<u64> {
        self.end_inclusive.checked_sub(self.start)?.checked_add(1)
    }

    /// Always `false` for a valid inclusive byte range (`start <= end_inclusive`).
    pub const fn is_empty(self) -> bool {
        false
    }
}

fn parse_strict_u64(raw: &str) -> Result<u64, TransportError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TransportError::ProtocolError);
    }
    raw.parse::<u64>()
        .map_err(|_| TransportError::ProtocolError)
}

pub(crate) fn parse_content_range(
    headers: &HeaderMap,
) -> Result<Option<ContentRange>, TransportError> {
    let mut values = headers.get_all(http::header::CONTENT_RANGE).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        // Reject ambiguous duplicate Content-Range headers.
        return Err(TransportError::ProtocolError);
    }
    let raw = first.to_str().map_err(|_| TransportError::ProtocolError)?;
    ContentRange::parse(raw).map(Some)
}

pub(crate) fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let mut values = headers.get_all(http::header::RETRY_AFTER).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER))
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
        if parsed.is_some_and(|prev| prev != len) {
            return Err(TransportError::ProtocolError);
        }
        parsed = Some(len);
    }
    Ok(parsed)
}

pub(crate) enum BodySource {
    Incoming {
        body: hyper::body::Incoming,
        _conn_guard: ConnGuard,
    },
    #[cfg(test)]
    Channel(tokio::sync::mpsc::Receiver<Result<Bytes, TransportError>>),
}

pub(crate) struct StreamConfig {
    pub(crate) encoding: ContentEncoding,
    pub(crate) max_bytes: u64,
    pub(crate) is_bodiless: bool,
    pub(crate) body_idle_timeout: Duration,
    pub(crate) total_deadline: Instant,
    pub(crate) cancel: CancellationToken,
}

struct ChunkQueueReader {
    queue: VecDeque<Bytes>,
    offset: usize,
    buffered_bytes: usize,
    eof: bool,
}

impl ChunkQueueReader {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            offset: 0,
            buffered_bytes: 0,
            eof: false,
        }
    }

    fn push(&mut self, chunk: Bytes) {
        if !chunk.is_empty() {
            self.buffered_bytes = self.buffered_bytes.saturating_add(chunk.len());
            self.queue.push_back(chunk);
        }
    }

    fn set_eof(&mut self) {
        self.eof = true;
    }

    fn is_eof(&self) -> bool {
        self.eof
    }

    fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }
}

impl BufRead for ChunkQueueReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self
            .queue
            .front()
            .is_some_and(|front| self.offset >= front.len())
        {
            self.queue.pop_front();
            self.offset = 0;
        }
        if let Some(front) = self.queue.front() {
            Ok(&front[self.offset..])
        } else if self.eof {
            Ok(&[])
        } else {
            Err(io::Error::new(
                ErrorKind::WouldBlock,
                "awaiting next wire frame",
            ))
        }
    }

    fn consume(&mut self, amt: usize) {
        let taken = amt.min(self.buffered_bytes);
        self.buffered_bytes -= taken;
        self.offset += amt;
        if self
            .queue
            .front()
            .is_some_and(|front| self.offset >= front.len())
        {
            self.queue.pop_front();
            self.offset = 0;
        }
    }
}

impl Read for ChunkQueueReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let avail = self.fill_buf()?;
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

struct GzipStreamState {
    decoder: GzDecoder<ChunkQueueReader>,
    header_ready: bool,
}

impl GzipStreamState {
    fn new() -> Self {
        Self {
            decoder: GzDecoder::new(ChunkQueueReader::new()),
            header_ready: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamState {
    Open,
    VerifiedEof,
    Failed(TransportError),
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
    content_range: Option<ContentRange>,
    retry_after: Option<Duration>,
    etag: Option<String>,
    set_cookies: Vec<SecretValue>,
    auth_headers: Option<AuthResponseHeaders>,
}

impl ResponseHead {
    pub(crate) fn from_http(
        status: u16,
        headers: &HeaderMap,
        final_scope: RequestScope,
        redirects_followed: usize,
        content_length: Option<u64>,
        content_range: Option<ContentRange>,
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

        let retry_after = parse_retry_after(headers);

        let mut set_cookies = Vec::new();
        if matches!(final_scope, RequestScope::Session(_)) {
            for val in headers.get_all(http::header::SET_COOKIE) {
                if let Ok(secret) = val
                    .to_str()
                    .map_err(|_| TransportError::InvalidHeader)
                    .and_then(SecretValue::new)
                {
                    set_cookies.push(secret);
                }
            }
        }

        let auth_headers = if matches!(final_scope, RequestScope::Auth) {
            Some(AuthResponseHeaders::from_http(headers))
        } else {
            None
        };

        Self {
            status,
            final_scope,
            redirects_followed,
            content_type,
            content_length,
            content_range,
            retry_after,
            etag,
            set_cookies,
            auth_headers,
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

    /// Declared `Content-Length` header value.
    ///
    /// For `HEAD` and `304 Not Modified`, this represents the resource's representation
    /// length while the transfer body itself is empty.
    pub const fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    /// Validated `Content-Range` byte-range metadata for HTTP `206 Partial Content`.
    ///
    /// Parsed strictly as a single satisfied `bytes <start>-<end>/<total|*>` header on `206`;
    /// always `None` for other statuses (including compliant `416` `bytes */N`).
    pub const fn content_range(&self) -> Option<ContentRange> {
        self.content_range
    }

    /// Bounded `Retry-After` delta-seconds delay (ASCII digits only, clamped to
    /// [`MAX_RETRY_AFTER`]). HTTP-date values, duplicates, and malformed values yield `None`.
    pub const fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }

    pub fn etag(&self) -> Option<&str> {
        self.etag.as_deref()
    }

    /// Raw `Set-Cookie` values from a `Session`-scoped response (always empty in `CookieFree`
    /// and `Auth` scopes). The transport never stores or automatically replays cookies.
    pub fn set_cookies(&self) -> &[SecretValue] {
        &self.set_cookies
    }

    /// Redacted IDMS authentication response headers (present only for `RequestScope::Auth`
    /// responses).
    pub fn auth_headers(&self) -> Option<&AuthResponseHeaders> {
        self.auth_headers.as_ref()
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
            .field("content_range", &self.content_range)
            .field("retry_after", &self.retry_after)
            .field("set_cookie_count", &self.set_cookies.len())
            .field("has_auth_headers", &self.auth_headers.is_some())
            .finish()
    }
}

/// Completed HTTP response headers paired with a bounded body stream.
pub struct Response {
    head: ResponseHead,
    stream: BoundedResponseStream,
}

impl Response {
    pub(crate) fn new(
        head: ResponseHead,
        source: BodySource,
        cfg: StreamConfig,
    ) -> Result<Self, TransportError> {
        let max_compressed_bytes = cfg
            .max_bytes
            .saturating_add(1024)
            .max(MIN_COMPRESSED_WIRE_CAP);

        if !cfg.is_bodiless {
            let limit = match cfg.encoding {
                ContentEncoding::Identity => cfg.max_bytes,
                ContentEncoding::Gzip => max_compressed_bytes,
            };
            if head
                .content_length()
                .is_some_and(|declared| declared > limit)
            {
                drop(source);
                return Err(TransportError::ResponseTooLarge);
            }
        }

        let gzip = if cfg.is_bodiless || cfg.encoding == ContentEncoding::Identity {
            None
        } else {
            Some(GzipStreamState::new())
        };

        let stream = BoundedResponseStream {
            state: StreamState::Open,
            source: Some(source),
            encoding: cfg.encoding,
            gzip,
            max_bytes: cfg.max_bytes,
            max_compressed_bytes,
            delivered_bytes: 0,
            wire_bytes: 0,
            declared_content_length: head.content_length(),
            is_bodiless: cfg.is_bodiless,
            body_idle_timeout: cfg.body_idle_timeout,
            total_deadline: cfg.total_deadline,
            cancel: cfg.cancel,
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

    pub const fn content_range(&self) -> Option<ContentRange> {
        self.head.content_range()
    }

    pub const fn retry_after(&self) -> Option<Duration> {
        self.head.retry_after()
    }

    pub fn set_cookies(&self) -> &[SecretValue] {
        self.head.set_cookies()
    }

    pub fn auth_headers(&self) -> Option<&AuthResponseHeaders> {
        self.head.auth_headers()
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
        let initial_cap = if self.stream.is_bodiless {
            0
        } else {
            self.head
                .content_length()
                .unwrap_or(0)
                .min(self.stream.max_bytes)
                .min(INITIAL_READ_CAP_LIMIT as u64) as usize
        };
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
/// Drops the underlying network stream and aborts its connection task immediately on
/// cancellation, timeout, size-limit breach, protocol error, or drop. Terminal failures
/// are persisted separately from verified EOF: repeated calls to [`Self::next_chunk`]
/// after an error always return that error rather than `Ok(None)`.
///
/// Callers writing to disk must treat any bytes received before `Ok(None)` as partial
/// data and commit via a caller-owned temporary file + atomic rename.
pub struct BoundedResponseStream {
    state: StreamState,
    source: Option<BodySource>,
    encoding: ContentEncoding,
    gzip: Option<GzipStreamState>,
    max_bytes: u64,
    max_compressed_bytes: u64,
    delivered_bytes: u64,
    wire_bytes: u64,
    declared_content_length: Option<u64>,
    is_bodiless: bool,
    body_idle_timeout: Duration,
    total_deadline: Instant,
    cancel: CancellationToken,
}

impl BoundedResponseStream {
    /// Returns the total number of payload bytes delivered to the caller so far.
    pub const fn bytes_delivered(&self) -> u64 {
        self.delivered_bytes
    }

    /// Reads the next bounded chunk, returning `Ok(None)` only on verified EOF.
    ///
    /// Once a terminal error occurs, subsequent calls continue returning that error.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        match self.state {
            StreamState::VerifiedEof => return Ok(None),
            StreamState::Failed(err) => return Err(err),
            StreamState::Open => {}
        }

        if self.cancel.is_cancelled() {
            return Err(self.fail(TransportError::Cancelled));
        }

        if self.is_bodiless {
            return self.next_bodiless_eof().await;
        }

        match self.encoding {
            ContentEncoding::Identity => self.next_identity_chunk().await,
            ContentEncoding::Gzip => self.next_gzip_chunk().await,
        }
    }

    async fn next_bodiless_eof(&mut self) -> Result<Option<Bytes>, TransportError> {
        loop {
            match self.read_next_wire_frame().await? {
                Some(chunk) if chunk.is_empty() => continue,
                Some(_) => return Err(self.fail(TransportError::ProtocolError)),
                None => {
                    self.finish_eof();
                    return Ok(None);
                }
            }
        }
    }

    async fn next_identity_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        loop {
            match self.read_next_wire_frame().await? {
                Some(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.wire_bytes = self.wire_bytes.saturating_add(chunk.len() as u64);
                    let next_total = self.delivered_bytes.saturating_add(chunk.len() as u64);
                    if next_total > self.max_bytes {
                        return Err(self.fail(TransportError::ResponseTooLarge));
                    }
                    self.delivered_bytes = next_total;
                    return Ok(Some(chunk));
                }
                None => {
                    if self
                        .declared_content_length
                        .is_some_and(|expected| self.wire_bytes < expected)
                    {
                        return Err(self.fail(TransportError::StreamTruncated));
                    }
                    self.finish_eof();
                    return Ok(None);
                }
            }
        }
    }

    async fn next_gzip_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        loop {
            let needs_prebuffer = match self.gzip.as_ref() {
                Some(gz) => {
                    !gz.header_ready
                        && !gz.decoder.get_ref().is_eof()
                        && gz.decoder.get_ref().buffered_bytes() < GZIP_HEADER_PREBUFFER
                }
                None => return Err(self.fail(TransportError::ProtocolError)),
            };

            if needs_prebuffer {
                self.pump_one_gzip_wire_frame().await?;
                continue;
            }

            let remaining = self.max_bytes.saturating_sub(self.delivered_bytes);
            // Allow reading up to 1 byte past `remaining` (capped at DECOMPRESS_CHUNK_CAP)
            // so we detect overflow without allocating unbounded working memory.
            let read_len = remaining.saturating_add(1).min(DECOMPRESS_CHUNK_CAP as u64) as usize;
            let mut out_buf = vec![0u8; read_len.max(1)];

            let read_res = match self.gzip.as_mut() {
                Some(gz) => {
                    gz.header_ready = true;
                    gz.decoder.read(&mut out_buf)
                }
                None => return Err(self.fail(TransportError::ProtocolError)),
            };

            match read_res {
                Ok(0) => {
                    // Single-member gzip completed; require verified HTTP EOF with no
                    // trailing bytes or extra members while preserving cancel/timeout/cap.
                    loop {
                        let (is_eof, has_trailing) = match self.gzip.as_ref() {
                            Some(gz) => (
                                gz.decoder.get_ref().is_eof(),
                                gz.decoder.get_ref().buffered_bytes() > 0,
                            ),
                            None => return Err(self.fail(TransportError::ProtocolError)),
                        };
                        if has_trailing {
                            return Err(self.fail(TransportError::ProtocolError));
                        }
                        if is_eof {
                            self.finish_eof();
                            return Ok(None);
                        }
                        self.pump_one_gzip_wire_frame().await?;
                    }
                }
                Ok(n) => {
                    let next_total = self.delivered_bytes.saturating_add(n as u64);
                    if next_total > self.max_bytes {
                        return Err(self.fail(TransportError::ResponseTooLarge));
                    }
                    self.delivered_bytes = next_total;
                    out_buf.truncate(n);
                    return Ok(Some(Bytes::from(out_buf)));
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    self.pump_one_gzip_wire_frame().await?;
                }
                Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
                    return Err(self.fail(TransportError::StreamTruncated));
                }
                Err(_) => {
                    return Err(self.fail(TransportError::ProtocolError));
                }
            }
        }
    }

    async fn pump_one_gzip_wire_frame(&mut self) -> Result<(), TransportError> {
        match self.read_next_wire_frame().await? {
            Some(chunk) => {
                if chunk.is_empty() {
                    return Ok(());
                }
                self.wire_bytes = self.wire_bytes.saturating_add(chunk.len() as u64);
                if self.wire_bytes > self.max_compressed_bytes {
                    return Err(self.fail(TransportError::ResponseTooLarge));
                }
                let Some(gz) = self.gzip.as_mut() else {
                    return Err(self.fail(TransportError::ProtocolError));
                };
                gz.decoder.get_mut().push(chunk);
                Ok(())
            }
            None => {
                if self
                    .declared_content_length
                    .is_some_and(|expected| self.wire_bytes < expected)
                {
                    return Err(self.fail(TransportError::StreamTruncated));
                }
                self.source = None;
                let Some(gz) = self.gzip.as_mut() else {
                    return Err(self.fail(TransportError::ProtocolError));
                };
                gz.decoder.get_mut().set_eof();
                Ok(())
            }
        }
    }

    async fn read_next_wire_frame(&mut self) -> Result<Option<Bytes>, TransportError> {
        let now = Instant::now();
        if now >= self.total_deadline {
            return Err(self.fail(TransportError::Timeout(TimeoutStage::Total)));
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
                BodySource::Incoming { body, .. } => loop {
                    match body.frame().await {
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
                Err(self.fail(TransportError::Cancelled))
            }
            res = tokio::time::timeout(wait_dur, next_fut) => {
                match res {
                    Ok(Ok(frame)) => Ok(frame),
                    Ok(Err(err)) => Err(self.fail(err)),
                    Err(_) => Err(self.fail(TransportError::Timeout(timeout_stage))),
                }
            }
        }
    }

    fn fail(&mut self, err: TransportError) -> TransportError {
        self.state = StreamState::Failed(err);
        self.source = None;
        self.gzip = None;
        err
    }

    fn finish_eof(&mut self) {
        self.state = StreamState::VerifiedEof;
        self.source = None;
        self.gzip = None;
    }
}

impl Drop for BoundedResponseStream {
    fn drop(&mut self) {
        self.source = None;
        self.gzip = None;
    }
}
