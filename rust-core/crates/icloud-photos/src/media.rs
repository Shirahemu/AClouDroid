//! Read-only `CookieFree` streaming media retrieval with container magic-byte
//! validation, independent size limits, status-specific refresh semantics, and
//! caller-owned atomic destination handling.

use std::fmt;

use icloud_policy::RequestScope;
use icloud_transport::CancellationToken;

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
/// The download engine writes chunks incrementally without buffering the full payload in
/// memory. It calls [`Self::commit`] **only** after verified EOF, passing magic-byte
/// validation, and staying within size bounds; on any failure or cancellation it calls
/// [`Self::abort`] so partial/invalid data is never committed.
pub trait MediaSink: Sized {
    type Output;

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), MediaSinkError>;

    fn commit(self) -> Result<Self::Output, MediaSinkError>;

    fn abort(self);
}

/// Metadata returned alongside the committed [`MediaSink::Output`].
#[derive(Debug, Eq, PartialEq)]
pub struct MediaDownloadResult<T> {
    pub output: T,
    pub status: u16,
    pub bytes_written: u64,
    pub content_type: Option<String>,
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

/// Executes a bounded, streaming `CookieFree` media download into `sink`.
pub async fn download_media_to_sink<S: MediaSink>(
    transport: &dyn PhotosTransport,
    limits: MediaDownloadLimits,
    request: MediaDownloadRequest,
    cancel: CancellationToken,
    mut sink: S,
) -> Result<MediaDownloadResult<S::Output>, PhotosError> {
    if let Err(err) = limits.validate() {
        sink.abort();
        return Err(err);
    }
    if cancel.is_cancelled() {
        sink.abort();
        return Err(PhotosError::Cancelled);
    }

    let class_cap = match request.size_class {
        MediaSizeClass::Thumbnail => limits.max_thumbnail_bytes,
        MediaSizeClass::FullMedia => limits.max_media_bytes,
    };
    let effective_max_bytes = match request.max_bytes_override {
        Some(0) => {
            sink.abort();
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

    let mut resp = match transport.send_media(media_req).await {
        Ok(r) => r,
        Err(err) => {
            sink.abort();
            return Err(err);
        }
    };

    if resp.final_scope != RequestScope::CookieFree {
        sink.abort();
        return Err(PhotosError::InvalidInput(
            "media response did not execute in CookieFree scope",
        ));
    }

    let valid_status = match request.range {
        Some(_) => resp.status == 206 || resp.status == 200,
        None => resp.status == 200,
    };
    if !valid_status {
        sink.abort();
        return Err(classify_cdn_status(resp.status, resp.retry_after_secs));
    }

    if resp
        .content_length
        .is_some_and(|declared| declared > effective_max_bytes)
    {
        sink.abort();
        return Err(PhotosError::MediaTooLarge);
    }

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
            sink.abort();
            return Err(PhotosError::Cancelled);
        }

        let next = match resp.stream.next_chunk().await {
            Ok(chunk) => chunk,
            Err(err) => {
                sink.abort();
                return Err(err);
            }
        };

        let Some(chunk) = next else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }

        let next_total = bytes_written
            .checked_add(chunk.len() as u64)
            .ok_or(PhotosError::MediaTooLarge);
        let next_total = match next_total {
            Ok(n) if n <= effective_max_bytes => n,
            _ => {
                sink.abort();
                return Err(PhotosError::MediaTooLarge);
            }
        };

        if check_magic && detected_magic.is_none() {
            let remaining_probe = limits.magic_probe_bytes.saturating_sub(probe_buf.len());
            let take = remaining_probe.min(chunk.len());
            let (prefix_part, remainder) = chunk.split_at(take);
            probe_buf.extend_from_slice(prefix_part);

            if is_html_or_xml_error_payload(&probe_buf) {
                sink.abort();
                return Err(PhotosError::InvalidMediaContent);
            }
            if let Some(magic) = detect_media_magic(&probe_buf) {
                if !request.expected_kind.accepts(magic) {
                    sink.abort();
                    return Err(PhotosError::InvalidMediaContent);
                }
                detected_magic = Some(magic);
                if sink.write_chunk(&probe_buf).is_err() {
                    sink.abort();
                    return Err(PhotosError::MediaSinkFailed);
                }
                probe_buf.clear();
                if !remainder.is_empty() && sink.write_chunk(remainder).is_err() {
                    sink.abort();
                    return Err(PhotosError::MediaSinkFailed);
                }
            } else if probe_buf.len() >= limits.magic_probe_bytes {
                sink.abort();
                return Err(PhotosError::InvalidMediaContent);
            }
        } else if sink.write_chunk(&chunk).is_err() {
            sink.abort();
            return Err(PhotosError::MediaSinkFailed);
        }

        bytes_written = next_total;
    }

    if check_magic && detected_magic.is_none() {
        // Stream ended before reaching `magic_probe_bytes`; validate whatever arrived.
        if probe_buf.is_empty() || is_html_or_xml_error_payload(&probe_buf) {
            sink.abort();
            return Err(PhotosError::InvalidMediaContent);
        }
        let Some(magic) = detect_media_magic(&probe_buf) else {
            sink.abort();
            return Err(PhotosError::InvalidMediaContent);
        };
        if !request.expected_kind.accepts(magic) {
            sink.abort();
            return Err(PhotosError::InvalidMediaContent);
        }
        detected_magic = Some(magic);
        if sink.write_chunk(&probe_buf).is_err() {
            sink.abort();
            return Err(PhotosError::MediaSinkFailed);
        }
        probe_buf.clear();
    }

    let output = match sink.commit() {
        Ok(out) => out,
        Err(_) => return Err(PhotosError::MediaSinkFailed),
    };

    Ok(MediaDownloadResult {
        output,
        status: resp.status,
        bytes_written,
        content_type: resp.content_type,
        detected_magic,
    })
}
