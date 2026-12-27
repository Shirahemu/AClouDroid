//! Read-only `CookieFree` streaming media retrieval with container magic-byte
//! validation, strict `Range`/`Content-Range` verification, independent size limits,
//! status-specific refresh semantics, and RAII-guarded caller-owned atomic destination handling.

use std::fmt;

use icloud_policy::RequestScope;
use icloud_transport::{CancellationToken, ContentRange};

use crate::config::{MediaDownloadLimits, SignedMediaUrl};
use crate::error::PhotosError;
use crate::transport::{ByteRange, MediaRequest, PhotosTransport};

/// Detected container magic signature from the leading bytes of a media stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaMagic {
    Jpeg,
    Png,
    Gif,
    WebP,
    IsoBmff,
}

/// Validation policy for container magic bytes on a media download.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpectedMediaKind {
    /// Any recognized image or video container (`JPEG`, `PNG`, `GIF`, `WebP`, or ISO BMFF `ftyp`).
    AnySupportedMedia,
    /// Preview / thumbnail images (`JPEG`, `PNG`, `GIF`, `WebP` only — rejects video/ISO BMFF
    /// containers so video bytes are never cached as thumbnails).
    PreviewImage,
}

impl ExpectedMediaKind {
    pub const fn accepts(self, magic: MediaMagic) -> bool {
        match self {
            Self::AnySupportedMedia => true,
            Self::PreviewImage => matches!(
                magic,
                MediaMagic::Jpeg | MediaMagic::Png | MediaMagic::Gif | MediaMagic::WebP
            ),
        }
    }
}

/// Download class selecting which independent size limit applies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaSizeClass {
    Thumbnail,
    FullMedia,
}

/// Parameters for a read-only signed CDN media download.
#[derive(Clone)]
pub struct MediaDownloadRequest {
    pub url: SignedMediaUrl,
    pub size_class: MediaSizeClass,
    pub expected_kind: ExpectedMediaKind,
    pub range: Option<ByteRange>,
    /// Optional tighter per-request byte cap (always clamped by [`MediaDownloadLimits`]).
    pub max_bytes_override: Option<u64>,
}

impl fmt::Debug for MediaDownloadRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaDownloadRequest")
            .field("url", &self.url)
            .field("size_class", &self.size_class)
            .field("expected_kind", &self.expected_kind)
            .field("range", &self.range)
            .field("max_bytes_override", &self.max_bytes_override)
            .finish()
    }
}

/// Error returned by a caller-owned [`MediaSink`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MediaSinkError;

impl fmt::Display for MediaSinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("media sink operation failed")
    }
}

impl std::error::Error for MediaSinkError {}

/// Caller-owned atomic destination for streaming media downloads.
///
/// The download engine wraps `MediaSink` in an RAII guard so [`Self::abort`] is
/// guaranteed on any early return, cancellation, stream error, sink write error, or
/// dropped/aborted async future. [`Self::commit`] is called **only** after verified EOF,
/// strict range/length verification, passing magic-byte validation, and a final
/// pre-commit cancellation check. If [`Self::commit`] returns `Err`, the sink
/// implementation is responsible for leaving no committed destination artifact.
pub trait MediaSink: Sized {
    type Output;

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), MediaSinkError>;

    fn commit(self) -> Result<Self::Output, MediaSinkError>;

    fn abort(self);
}

/// RAII guard guaranteeing `MediaSink::abort()` on drop unless `commit()` was invoked.
struct SinkGuard<S: MediaSink> {
    sink: Option<S>,
}

impl<S: MediaSink> SinkGuard<S> {
    fn new(sink: S) -> Self {
        Self { sink: Some(sink) }
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), MediaSinkError> {
        match self.sink.as_mut() {
            Some(s) => s.write_chunk(chunk),
            None => Err(MediaSinkError),
        }
    }

    fn commit(mut self) -> Result<S::Output, MediaSinkError> {
        match self.sink.take() {
            Some(s) => s.commit(),
            None => Err(MediaSinkError),
        }
    }
}

impl<S: MediaSink> Drop for SinkGuard<S> {
    fn drop(&mut self) {
        if let Some(s) = self.sink.take() {
            s.abort();
        }
    }
}

/// Metadata returned alongside the committed [`MediaSink::Output`].
#[derive(Debug, Eq, PartialEq)]
pub struct MediaDownloadResult<T> {
    pub output: T,
    pub status: u16,
    pub bytes_written: u64,
    pub content_type: Option<String>,
    pub content_range: Option<ContentRange>,
    pub detected_magic: Option<MediaMagic>,
}

/// Detects recognized photo/video container magic bytes from the leading bytes of a stream.
pub fn detect_media_magic(prefix: &[u8]) -> Option<MediaMagic> {
    if prefix.len() >= 3 && prefix[0] == 0xFF && prefix[1] == 0xD8 && prefix[2] == 0xFF {
        return Some(MediaMagic::Jpeg);
    }
    if prefix.len() >= 8 && &prefix[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some(MediaMagic::Png);
    }
    if prefix.len() >= 6 && (&prefix[..6] == b"GIF87a" || &prefix[..6] == b"GIF89a") {
        return Some(MediaMagic::Gif);
    }
    if prefix.len() >= 12 && &prefix[..4] == b"RIFF" && &prefix[8..12] == b"WEBP" {
        return Some(MediaMagic::WebP);
    }
    if prefix.len() >= 12 && &prefix[4..8] == b"ftyp" {
        return Some(MediaMagic::IsoBmff);
    }
    None
}

/// Returns `true` if the leading bytes look like an HTML or XML error page returned with HTTP 200.
pub fn is_html_or_xml_error_payload(prefix: &[u8]) -> bool {
    let trimmed = prefix
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .and_then(|start| prefix.get(start..))
        .unwrap_or(&[]);
    let check_len = trimmed.len().min(16);
    let head = &trimmed[..check_len];
    let lower: Vec<u8> = head.iter().map(u8::to_ascii_lowercase).collect();
    lower.starts_with(b"<!doctype")
        || lower.starts_with(b"<html")
        || lower.starts_with(b"<?xml")
        || lower.starts_with(b"<error")
        || lower.starts_with(b"<head")
        || lower.starts_with(b"<body")
}

/// Classifies a non-2xx CDN response status with explicit signed-URL refresh semantics.
pub fn classify_cdn_status(status: u16, retry_after_secs: Option<u64>) -> PhotosError {
    match status {
        403 | 410 => PhotosError::SignedUrlExpired {
            http_status: status,
        },
        503 => PhotosError::CdnServiceUnavailable,
        429 => PhotosError::RateLimited {
            http_status: status,
            retry_after_secs,
        },
        408 | 504 => PhotosError::HttpTimeout {
            http_status: status,
        },
        404 => PhotosError::NotFound {
            http_status: status,
        },
        _ => PhotosError::HttpStatus {
            http_status: status,
            server_error_code: None,
        },
    }
}

/// Validates a `206 Partial Content` `Content-Range` against the requested [`ByteRange`],
/// declared `Content-Length`, and `effective_max_bytes`, returning the checked expected body length.
fn validate_partial_content_range(
    requested: ByteRange,
    content_range: Option<ContentRange>,
    content_length: Option<u64>,
    effective_max_bytes: u64,
) -> Result<(ContentRange, u64), PhotosError> {
    let cr = content_range.ok_or(PhotosError::InvalidMediaContent)?;
    if cr.start() != requested.start() {
        return Err(PhotosError::InvalidMediaContent);
    }

    match requested.end_inclusive() {
        Some(req_end) => {
            if cr.end_inclusive() > req_end {
                return Err(PhotosError::InvalidMediaContent);
            }
            if cr.end_inclusive() < req_end {
                // RFC 9110 §14.1.2: a shorter end is only valid when clamped at resource EOF.
                let Some(total) = cr.total_length() else {
                    return Err(PhotosError::InvalidMediaContent);
                };
                if cr.end_inclusive().checked_add(1) != Some(total) {
                    return Err(PhotosError::InvalidMediaContent);
                }
            }
        }
        None => {
            // Open-ended range (`bytes=start-`): require a known total length so EOF can be
            // proven at the expected final byte (`end + 1 == total`).
            let Some(total) = cr.total_length() else {
                return Err(PhotosError::InvalidMediaContent);
            };
            if cr.end_inclusive().checked_add(1) != Some(total) {
                return Err(PhotosError::InvalidMediaContent);
            }
        }
    }

    let expected_len = cr.len().ok_or(PhotosError::InvalidMediaContent)?;
    if content_length.is_some_and(|declared| declared != expected_len) {
        return Err(PhotosError::InvalidMediaContent);
    }
    if expected_len > effective_max_bytes {
        return Err(PhotosError::MediaTooLarge);
    }

    Ok((cr, expected_len))
}

/// Executes a bounded, streaming `CookieFree` media download into `sink`.
pub async fn download_media_to_sink<S: MediaSink>(
    transport: &dyn PhotosTransport,
    limits: MediaDownloadLimits,
    request: MediaDownloadRequest,
    cancel: CancellationToken,
    sink: S,
) -> Result<MediaDownloadResult<S::Output>, PhotosError> {
    let mut guard = SinkGuard::new(sink);

    limits.validate()?;
    if cancel.is_cancelled() {
        return Err(PhotosError::Cancelled);
    }

    let class_cap = match request.size_class {
        MediaSizeClass::Thumbnail => limits.max_thumbnail_bytes,
        MediaSizeClass::FullMedia => limits.max_media_bytes,
    };
    let effective_max_bytes = match request.max_bytes_override {
        Some(0) => {
            return Err(PhotosError::InvalidInput("max_bytes_override must be > 0"));
        }
        Some(override_cap) => override_cap.min(class_cap),
        None => class_cap,
    };

    let media_req = MediaRequest {
        url: request.url,
        range: request.range,
        max_response_bytes: effective_max_bytes,
        cancel: cancel.clone(),
    };

    let mut resp = transport.send_media(media_req).await?;

    if resp.final_scope != RequestScope::CookieFree {
        return Err(PhotosError::InvalidInput(
            "media response did not execute in CookieFree scope",
        ));
    }

    // Strict Range semantics:
    // - Ranged requests MUST receive 206 Partial Content with a single validated Content-Range
    //   matching the requested start/end (HTTP 200 full/HTML body is rejected).
    // - Non-ranged requests MUST receive 200 OK.
    let (validated_content_range, expected_exact_bytes) = match request.range {
        Some(req_range) => {
            if resp.status == 200 {
                return Err(PhotosError::InvalidMediaContent);
            }
            if resp.status != 206 {
                return Err(classify_cdn_status(resp.status, resp.retry_after_secs));
            }
            let (cr, expected_len) = validate_partial_content_range(
                req_range,
                resp.content_range,
                resp.content_length,
                effective_max_bytes,
            )?;
            (Some(cr), Some(expected_len))
        }
        None => {
            if resp.status != 200 {
                return Err(classify_cdn_status(resp.status, resp.retry_after_secs));
            }
            if resp
                .content_length
                .is_some_and(|declared| declared > effective_max_bytes)
            {
                return Err(PhotosError::MediaTooLarge);
            }
            (None, resp.content_length)
        }
    };

    let check_magic = request.range.is_none_or(|r| r.start() == 0);
    let mut probe_buf: Vec<u8> = if check_magic {
        Vec::with_capacity(limits.magic_probe_bytes.min(64))
    } else {
        Vec::new()
    };
    let mut detected_magic: Option<MediaMagic> = None;
    let mut bytes_written: u64 = 0;

    loop {
        if cancel.is_cancelled() {
            return Err(PhotosError::Cancelled);
        }

        let Some(chunk) = resp.stream.next_chunk().await? else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }

        let next_total = bytes_written
            .checked_add(chunk.len() as u64)
            .ok_or(PhotosError::MediaTooLarge)?;
        if next_total > effective_max_bytes {
            return Err(PhotosError::MediaTooLarge);
        }
        if expected_exact_bytes.is_some_and(|expected| next_total > expected) {
            return Err(PhotosError::InvalidMediaContent);
        }

        if check_magic && detected_magic.is_none() {
            let remaining_probe = limits.magic_probe_bytes.saturating_sub(probe_buf.len());
            let take = remaining_probe.min(chunk.len());
            let (prefix_part, remainder) = chunk.split_at(take);
            probe_buf.extend_from_slice(prefix_part);

            if is_html_or_xml_error_payload(&probe_buf) {
                return Err(PhotosError::InvalidMediaContent);
            }
            if let Some(magic) = detect_media_magic(&probe_buf) {
                if !request.expected_kind.accepts(magic) {
                    return Err(PhotosError::InvalidMediaContent);
                }
                detected_magic = Some(magic);
                guard
                    .write_chunk(&probe_buf)
                    .map_err(|_| PhotosError::MediaSinkFailed)?;
                probe_buf.clear();
                if !remainder.is_empty() {
                    guard
                        .write_chunk(remainder)
                        .map_err(|_| PhotosError::MediaSinkFailed)?;
                }
            } else if probe_buf.len() >= limits.magic_probe_bytes {
                return Err(PhotosError::InvalidMediaContent);
            }
        } else {
            guard
                .write_chunk(&chunk)
                .map_err(|_| PhotosError::MediaSinkFailed)?;
        }

        bytes_written = next_total;
    }

    if check_magic && detected_magic.is_none() {
        if probe_buf.is_empty() || is_html_or_xml_error_payload(&probe_buf) {
            return Err(PhotosError::InvalidMediaContent);
        }
        let Some(magic) = detect_media_magic(&probe_buf) else {
            return Err(PhotosError::InvalidMediaContent);
        };
        if !request.expected_kind.accepts(magic) {
            return Err(PhotosError::InvalidMediaContent);
        }
        detected_magic = Some(magic);
        guard
            .write_chunk(&probe_buf)
            .map_err(|_| PhotosError::MediaSinkFailed)?;
        probe_buf.clear();
    }

    if expected_exact_bytes.is_some_and(|expected| bytes_written != expected) {
        return Err(PhotosError::InvalidMediaContent);
    }

    // Final cancellation check after verified EOF immediately before atomic commit.
    // Returning Err drops `guard`, invoking `MediaSink::abort()`.
    if cancel.is_cancelled() {
        return Err(PhotosError::Cancelled);
    }

    let output = guard.commit().map_err(|_| PhotosError::MediaSinkFailed)?;

    Ok(MediaDownloadResult {
        output,
        status: resp.status,
        bytes_written,
        content_type: resp.content_type,
        content_range: validated_content_range,
        detected_magic,
    })
}
