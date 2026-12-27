//! Privacy-safe structured error types for `icloud-photos`.
//!
//! `Display` and `Debug` deliberately omit raw URLs, signed query strings,
//! cookies, Apple response bodies, and private user/asset identifiers.

use std::fmt;

use icloud_policy::Violation;
use icloud_transport::TransportError;
use icloud_types::ErrorCode;

/// Known CloudKit server error codes parsed from structured error fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloudKitServerErrorCode {
    BadRequest,
    NotFound,
    AccessDenied,
    Conflict,
    QuotaExceeded,
    ZoneNotFound,
    ChangeTokenExpired,
    AuthenticationFailed,
    Throttled,
    Other,
}

impl CloudKitServerErrorCode {
    /// Parses a known CloudKit `serverErrorCode` token without storing arbitrary server text.
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "BAD_REQUEST" => Self::BadRequest,
            "NOT_FOUND" => Self::NotFound,
            "ACCESS_DENIED" => Self::AccessDenied,
            "CONFLICT" => Self::Conflict,
            "QUOTA_EXCEEDED" => Self::QuotaExceeded,
            "ZONE_NOT_FOUND" => Self::ZoneNotFound,
            "CHANGE_TOKEN_EXPIRED" => Self::ChangeTokenExpired,
            "AUTHENTICATION_FAILED" | "AUTHENTICATION_REQUIRED" => Self::AuthenticationFailed,
            "THROTTLED" => Self::Throttled,
            _ => Self::Other,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "BAD_REQUEST",
            Self::NotFound => "NOT_FOUND",
            Self::AccessDenied => "ACCESS_DENIED",
            Self::Conflict => "CONFLICT",
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::ZoneNotFound => "ZONE_NOT_FOUND",
            Self::ChangeTokenExpired => "CHANGE_TOKEN_EXPIRED",
            Self::AuthenticationFailed => "AUTHENTICATION_FAILED",
            Self::Throttled => "THROTTLED",
            Self::Other => "OTHER",
        }
    }
}

/// Per-record error returned inside an HTTP 200 CloudKit batch response (e.g. `records/lookup`).
#[derive(Clone, Eq, PartialEq)]
pub struct RecordError {
    pub record_name: String,
    pub server_error_code: CloudKitServerErrorCode,
}

impl fmt::Debug for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordError")
            .field("record_name_len", &self.record_name.len())
            .field("server_error_code", &self.server_error_code)
            .finish()
    }
}

/// Structured, privacy-safe Photos service error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhotosError {
    /// Request blocked by `icloud-policy` before any network I/O.
    Policy(Violation),
    /// Transport-level failure (DNS, TLS, timeout, cancellation, size limit).
    Transport(TransportError),
    /// Invalid caller input or configuration (e.g., empty album ID, bad limit, invalid range).
    InvalidInput(&'static str),
    /// CloudKit session expired or misrouted (HTTP 401/421). Caller must re-authenticate and
    /// discard any active continuation cursor.
    AuthExpired { http_status: u16 },
    /// Rate limited (HTTP 429). Caller should back off and retry without rebuilding the session.
    RateLimited {
        http_status: u16,
        retry_after_secs: Option<u64>,
    },
    /// Request timed out at HTTP status level (408/504).
    HttpTimeout { http_status: u16 },
    /// Resource or endpoint not found (HTTP 404).
    NotFound { http_status: u16 },
    /// Quota exceeded (HTTP 507 or CloudKit `QUOTA_EXCEEDED`).
    QuotaExceeded { http_status: u16 },
    /// Conflict (CloudKit `CONFLICT`).
    Conflict { http_status: u16 },
    /// CloudKit rejected the request (typically HTTP 400 `BAD_REQUEST`, e.g., expired cursor
    /// or invalid `syncToken`). `reset_cursor` indicates the caller should discard the cursor.
    BadRequest {
        http_status: u16,
        server_error_code: Option<CloudKitServerErrorCode>,
        reset_cursor: bool,
    },
    /// Other non-2xx HTTP status from CloudKit or CDN.
    HttpStatus {
        http_status: u16,
        server_error_code: Option<CloudKitServerErrorCode>,
    },
    /// `zones/list` returned HTTP 200 without a `PrimarySync` zone.
    ZoneMissing,
    /// Malformed JSON, unexpected schema, or checked numeric conversion failure.
    Parse,
    /// Pagination detected a repeated continuation cursor or stalled sync token.
    PaginationLoop,
    /// Pagination exceeded the configured maximum page bound.
    PageLimitExceeded,
    /// Signed CDN media URL expired (HTTP 403 or 410). Caller should refresh the URL via
    /// `refresh_asset_urls` and NEVER rebuild the iCloud session.
    SignedUrlExpired { http_status: u16 },
    /// CDN returned HTTP 503 (often caused by accidental session/Origin headers or transient edge error).
    CdnServiceUnavailable,
    /// CDN returned HTTP 200 with HTML/XML or unrecognized/mismatched container magic bytes.
    InvalidMediaContent,
    /// Media payload exceeded configured download size limit.
    MediaTooLarge,
    /// Caller-owned media sink failed during write or atomic commit.
    MediaSinkFailed,
    /// Requested operation requires binary metadata parsing not yet implemented in this bounded phase.
    UnsupportedBinaryFormat,
    /// Operation was cooperatively cancelled.
    Cancelled,
}

impl PhotosError {
    /// Maps this error to the shared stable protocol [`ErrorCode`].
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::Policy(v) => v.code(),
            Self::Transport(t) => t.code(),
            Self::InvalidInput(_) => ErrorCode::Unknown,
            Self::AuthExpired { .. } => ErrorCode::AuthExpired,
            Self::RateLimited { .. } => ErrorCode::RateLimited,
            Self::HttpTimeout { .. } => ErrorCode::Timeout,
            Self::NotFound { .. } => ErrorCode::NotFound,
            Self::QuotaExceeded { .. } => ErrorCode::QuotaExceeded,
            Self::Conflict { .. } => ErrorCode::Conflict,
            Self::BadRequest { .. } => ErrorCode::Unknown,
            Self::HttpStatus { http_status, .. } => {
                match icloud_types::classify_http_status(http_status) {
                    Some(code) => code,
                    None => ErrorCode::Unknown,
                }
            }
            Self::ZoneMissing => ErrorCode::ZoneMissing,
            Self::Parse
            | Self::PaginationLoop
            | Self::PageLimitExceeded
            | Self::InvalidMediaContent
            | Self::MediaTooLarge => ErrorCode::Parse,
            Self::SignedUrlExpired { .. }
            | Self::CdnServiceUnavailable
            | Self::MediaSinkFailed
            | Self::UnsupportedBinaryFormat => ErrorCode::Unknown,
            Self::Cancelled => ErrorCode::Cancelled,
        }
    }

    /// Returns `true` if the error signals that a signed CDN URL should be refreshed via
    /// `records/lookup` rather than rebuilding the iCloud session.
    pub const fn should_refresh_signed_url(self) -> bool {
        matches!(self, Self::SignedUrlExpired { .. })
    }

    /// Returns `true` if the error signals that the caller must NOT rebuild the iCloud session
    /// and may retry with backoff.
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RateLimited { .. }
                | Self::HttpTimeout { .. }
                | Self::CdnServiceUnavailable
                | Self::Transport(TransportError::Timeout(_))
        )
    }

    /// Returns `true` if the caller should discard its current continuation cursor or sync token.
    pub const fn should_reset_cursor(self) -> bool {
        matches!(
            self,
            Self::AuthExpired { .. }
                | Self::PaginationLoop
                | Self::BadRequest {
                    reset_cursor: true,
                    ..
                }
        )
    }

    /// Returns the associated HTTP status code if the error originated from an HTTP response.
    pub const fn http_status(self) -> Option<u16> {
        match self {
            Self::AuthExpired { http_status }
            | Self::RateLimited { http_status, .. }
            | Self::HttpTimeout { http_status }
            | Self::NotFound { http_status }
            | Self::QuotaExceeded { http_status }
            | Self::Conflict { http_status }
            | Self::BadRequest { http_status, .. }
            | Self::HttpStatus { http_status, .. }
            | Self::SignedUrlExpired { http_status } => Some(http_status),
            Self::ZoneMissing => Some(200),
            Self::CdnServiceUnavailable => Some(503),
            _ => None,
        }
    }
}

impl From<Violation> for PhotosError {
    fn from(value: Violation) -> Self {
        Self::Policy(value)
    }
}

impl From<TransportError> for PhotosError {
    fn from(value: TransportError) -> Self {
        match value {
            TransportError::Policy(v) => Self::Policy(v),
            TransportError::Cancelled => Self::Cancelled,
            other => Self::Transport(other),
        }
    }
}

impl fmt::Display for PhotosError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(v) => write!(f, "Policy violation: {v}"),
            Self::Transport(t) => write!(f, "Transport error: {t}"),
            Self::InvalidInput(msg) => write!(f, "Invalid input: {msg}"),
            Self::AuthExpired { http_status } => {
                write!(f, "Session expired or misrouted (HTTP {http_status})")
            }
            Self::RateLimited {
                http_status,
                retry_after_secs: Some(secs),
            } => write!(f, "Rate limited (HTTP {http_status}, retry after {secs}s)"),
            Self::RateLimited {
                http_status,
                retry_after_secs: None,
            } => write!(f, "Rate limited (HTTP {http_status})"),
            Self::HttpTimeout { http_status } => {
                write!(f, "Request timed out (HTTP {http_status})")
            }
            Self::NotFound { http_status } => write!(f, "Resource not found (HTTP {http_status})"),
            Self::QuotaExceeded { http_status } => {
                write!(f, "Storage quota exceeded (HTTP {http_status})")
            }
            Self::Conflict { http_status } => write!(f, "Record conflict (HTTP {http_status})"),
            Self::BadRequest {
                http_status,
                server_error_code,
                ..
            } => match server_error_code {
                Some(code) => write!(
                    f,
                    "CloudKit rejected request (HTTP {http_status}, {})",
                    code.as_str()
                ),
                None => write!(f, "CloudKit rejected request (HTTP {http_status})"),
            },
            Self::HttpStatus { http_status, .. } => {
                write!(f, "Unexpected HTTP status ({http_status})")
            }
            Self::ZoneMissing => f.write_str("PrimarySync photos zone is unavailable"),
            Self::Parse => f.write_str("Failed to parse CloudKit response"),
            Self::PaginationLoop => {
                f.write_str("Pagination aborted after detecting a repeated cursor or stalled token")
            }
            Self::PageLimitExceeded => {
                f.write_str("Pagination exceeded the configured maximum page limit")
            }
            Self::SignedUrlExpired { http_status } => {
                write!(f, "Signed media URL expired (HTTP {http_status})")
            }
            Self::CdnServiceUnavailable => f.write_str("Media CDN service unavailable (HTTP 503)"),
            Self::InvalidMediaContent => {
                f.write_str("Downloaded media failed container magic-byte validation")
            }
            Self::MediaTooLarge => f.write_str("Media response exceeded configured size limit"),
            Self::MediaSinkFailed => {
                f.write_str("Caller media destination failed to write or commit")
            }
            Self::UnsupportedBinaryFormat => {
                f.write_str("Binary metadata format decoding is deferred in this version")
            }
            Self::Cancelled => f.write_str("Operation was cancelled"),
        }
    }
}

impl std::error::Error for PhotosError {}
