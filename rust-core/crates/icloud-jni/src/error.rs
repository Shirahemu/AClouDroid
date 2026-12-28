//! Privacy-safe, structured error vocabulary and panic-boundary envelopes for `icloud-jni`.
//!
//! All error messages are stable English constants. Raw URLs, cookies, HTTP headers,
//! DSIDs, passwords, 2FA codes, filenames, panic payloads, and Apple server bodies are
//! never included in serialized DTOs, `Debug`, or `Display`.

use std::fmt;

use icloud_auth::{AuthError, RecoveryReason};
use icloud_photos::PhotosError;
use icloud_photos_facade::FacadeError;
use icloud_session::{SessionError, SessionStoreError};
use icloud_types::ErrorCode;
use serde::{Deserialize, Serialize};

use crate::protocol::DTO_SCHEMA_VERSION;

/// Machine-readable bridge error code serialized across JNI.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BridgeErrorCode {
    AbiMismatch,
    HandleClosed,
    InvalidHandle,
    StaleAttempt,
    StaleMediaHandle,
    QueueFull,
    ReentrancyDenied,
    PayloadTooLarge,
    InvalidUtf8,
    SchemaVersionMismatch,
    InvalidRequest,
    InternalPanic,
    CallbackFailed,
    Cancelled,
    AuthExpired,
    InvalidCredentials,
    InvalidCode,
    WebAuthRequired,
    AccountLocked,
    RateLimited,
    NotFound,
    Timeout,
    Network,
    Parse,
    ZoneMissing,
    Conflict,
    QuotaExceeded,
    PolicyViolation,
    CleanupPending,
    NotAuthenticated,
    SessionInvalidated,
    RegionMismatch,
    PhotosEndpointUnavailable,
    InvalidEndpoint,
    SignedUrlExpired,
    CdnServiceUnavailable,
    InvalidMediaContent,
    MediaTooLarge,
    MediaSinkFailed,
    StorageReadFailed,
    StorageWriteFailed,
    StorageCommitUncertain,
    StorageCleanupFailed,
    Unknown,
}

impl BridgeErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AbiMismatch => "ABI_MISMATCH",
            Self::HandleClosed => "HANDLE_CLOSED",
            Self::InvalidHandle => "INVALID_HANDLE",
            Self::StaleAttempt => "STALE_ATTEMPT",
            Self::StaleMediaHandle => "STALE_MEDIA_HANDLE",
            Self::QueueFull => "QUEUE_FULL",
            Self::ReentrancyDenied => "REENTRANCY_DENIED",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::InvalidUtf8 => "INVALID_UTF8",
            Self::SchemaVersionMismatch => "SCHEMA_VERSION_MISMATCH",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::InternalPanic => "INTERNAL_PANIC",
            Self::CallbackFailed => "CALLBACK_FAILED",
            Self::Cancelled => "CANCELLED",
            Self::AuthExpired => "AUTH_EXPIRED",
            Self::InvalidCredentials => "INVALID_CREDENTIALS",
            Self::InvalidCode => "INVALID_CODE",
            Self::WebAuthRequired => "WEB_AUTH_REQUIRED",
            Self::AccountLocked => "ACCOUNT_LOCKED",
            Self::RateLimited => "RATE_LIMITED",
            Self::NotFound => "NOT_FOUND",
            Self::Timeout => "TIMEOUT",
            Self::Network => "NETWORK",
            Self::Parse => "PARSE",
            Self::ZoneMissing => "ZONE_MISSING",
            Self::Conflict => "CONFLICT",
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::PolicyViolation => "POLICY_VIOLATION",
            Self::CleanupPending => "CLEANUP_PENDING",
            Self::NotAuthenticated => "NOT_AUTHENTICATED",
            Self::SessionInvalidated => "SESSION_INVALIDATED",
            Self::RegionMismatch => "REGION_MISMATCH",
            Self::PhotosEndpointUnavailable => "PHOTOS_ENDPOINT_UNAVAILABLE",
            Self::InvalidEndpoint => "INVALID_ENDPOINT",
            Self::SignedUrlExpired => "SIGNED_URL_EXPIRED",
            Self::CdnServiceUnavailable => "CDN_SERVICE_UNAVAILABLE",
            Self::InvalidMediaContent => "INVALID_MEDIA_CONTENT",
            Self::MediaTooLarge => "MEDIA_TOO_LARGE",
            Self::MediaSinkFailed => "MEDIA_SINK_FAILED",
            Self::StorageReadFailed => "STORAGE_READ_FAILED",
            Self::StorageWriteFailed => "STORAGE_WRITE_FAILED",
            Self::StorageCommitUncertain => "STORAGE_COMMIT_UNCERTAIN",
            Self::StorageCleanupFailed => "STORAGE_CLEANUP_FAILED",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub const fn default_message(self) -> &'static str {
        match self {
            Self::AbiMismatch => "Native bridge ABI or DTO schema version is incompatible.",
            Self::HandleClosed => "Bridge handle has already been closed.",
            Self::InvalidHandle => "Bridge handle is invalid or belongs to a different owner.",
            Self::StaleAttempt => {
                "Authentication attempt is stale, cancelled, or no longer active."
            }
            Self::StaleMediaHandle => "Media handle is stale or invalid for the active session.",
            Self::QueueFull => "Bridge operation queue is at capacity; retry later.",
            Self::ReentrancyDenied => {
                "Reentrant bridge invocation from inside a callback is forbidden."
            }
            Self::PayloadTooLarge => "Payload exceeded the 1 MiB bridge DTO or secret size limit.",
            Self::InvalidUtf8 => "Payload is not valid strict UTF-8.",
            Self::SchemaVersionMismatch => "Unsupported DTO schema version.",
            Self::InvalidRequest => "Request payload is malformed or failed validation.",
            Self::InternalPanic => "Native bridge encountered an internal failure.",
            Self::CallbackFailed => "Platform callback failed.",
            Self::Cancelled => "The operation was cancelled.",
            Self::AuthExpired => "Your session has expired.",
            Self::InvalidCredentials => "The account credentials were rejected.",
            Self::InvalidCode => "The verification code was rejected or has expired.",
            Self::WebAuthRequired => "Additional interactive web authentication is required.",
            Self::AccountLocked => "The account is locked or disabled.",
            Self::RateLimited => "Too many requests. Please try again later.",
            Self::NotFound => "The requested item was not found.",
            Self::Timeout => "The request timed out.",
            Self::Network => "A network connection could not be established.",
            Self::Parse => "The service returned an unsupported response.",
            Self::ZoneMissing => "The requested cloud zone is unavailable.",
            Self::Conflict => "The operation conflicted with current state.",
            Self::QuotaExceeded => "Your iCloud storage is full.",
            Self::PolicyViolation => "The request was blocked by the privacy policy.",
            Self::CleanupPending => {
                "Previous logout cleanup is incomplete; retry cleanup before continuing."
            }
            Self::NotAuthenticated => "No active authenticated session.",
            Self::SessionInvalidated => {
                "Session was invalidated while the operation was in flight."
            }
            Self::RegionMismatch => "Account or endpoint does not match the selected region.",
            Self::PhotosEndpointUnavailable => {
                "iCloud Photos service endpoint is unavailable for this session."
            }
            Self::InvalidEndpoint => "Service endpoint failed policy validation.",
            Self::SignedUrlExpired => "Signed media handle expired; refresh handles and retry.",
            Self::CdnServiceUnavailable => "Media delivery service is temporarily unavailable.",
            Self::InvalidMediaContent => "Downloaded media failed container validation.",
            Self::MediaTooLarge => "Media payload exceeded the configured size limit.",
            Self::MediaSinkFailed => "Failed to stage or commit downloaded media.",
            Self::StorageReadFailed => "Failed to read persisted session state.",
            Self::StorageWriteFailed => "Failed to persist session state before commit.",
            Self::StorageCommitUncertain => {
                "Session persistence outcome is uncertain; cleanup is required."
            }
            Self::StorageCleanupFailed => "Failed to complete session cleanup.",
            Self::Unknown => "The operation could not be completed.",
        }
    }

    pub const fn protocol_code(self) -> ErrorCode {
        match self {
            Self::Cancelled => ErrorCode::Cancelled,
            Self::AuthExpired
            | Self::NotAuthenticated
            | Self::SessionInvalidated
            | Self::RegionMismatch => ErrorCode::AuthExpired,
            Self::InvalidCredentials => ErrorCode::InvalidCredentials,
            Self::InvalidCode => ErrorCode::InvalidCode,
            Self::WebAuthRequired => ErrorCode::WebAuthRequired,
            Self::AccountLocked => ErrorCode::AccountLocked,
            Self::RateLimited => ErrorCode::RateLimited,
            Self::NotFound => ErrorCode::NotFound,
            Self::Timeout => ErrorCode::Timeout,
            Self::Network => ErrorCode::Network,
            Self::Parse | Self::InvalidMediaContent | Self::MediaTooLarge => ErrorCode::Parse,
            Self::ZoneMissing | Self::PhotosEndpointUnavailable => ErrorCode::ZoneMissing,
            Self::Conflict | Self::CleanupPending | Self::ReentrancyDenied => ErrorCode::Conflict,
            Self::QuotaExceeded => ErrorCode::QuotaExceeded,
            Self::PolicyViolation | Self::InvalidEndpoint => ErrorCode::PolicyViolation,
            Self::AbiMismatch
            | Self::HandleClosed
            | Self::InvalidHandle
            | Self::StaleAttempt
            | Self::StaleMediaHandle
            | Self::QueueFull
            | Self::PayloadTooLarge
            | Self::InvalidUtf8
            | Self::SchemaVersionMismatch
            | Self::InvalidRequest
            | Self::InternalPanic
            | Self::CallbackFailed
            | Self::SignedUrlExpired
            | Self::CdnServiceUnavailable
            | Self::MediaSinkFailed
            | Self::StorageReadFailed
            | Self::StorageWriteFailed
            | Self::StorageCommitUncertain
            | Self::StorageCleanupFailed
            | Self::Unknown => ErrorCode::Unknown,
        }
    }
}

/// Wire-safe recovery reason matching `icloud_auth::RecoveryReason`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecoveryReasonDto {
    HashcashChallenge,
    InteractiveChallengeGate,
    UnsupportedProtocol,
    IncompleteChallenge,
    ServerRequestedWebAuth,
}

impl From<RecoveryReason> for RecoveryReasonDto {
    fn from(value: RecoveryReason) -> Self {
        match value {
            RecoveryReason::HashcashChallenge => Self::HashcashChallenge,
            RecoveryReason::InteractiveChallengeGate => Self::InteractiveChallengeGate,
            RecoveryReason::UnsupportedProtocol => Self::UnsupportedProtocol,
            RecoveryReason::IncompleteChallenge => Self::IncompleteChallenge,
            RecoveryReason::ServerRequestedWebAuth => Self::ServerRequestedWebAuth,
        }
    }
}

/// Structured error payload returned inside every failed bridge JSON response envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeErrorDto {
    pub code: BridgeErrorCode,
    pub protocol_code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_reason: Option<RecoveryReasonDto>,
    pub should_refresh_media_handles: bool,
    pub should_reset_cursor: bool,
    pub is_retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

impl BridgeErrorDto {
    pub fn simple(code: BridgeErrorCode) -> Self {
        Self {
            code,
            protocol_code: code.protocol_code().as_str().to_owned(),
            message: code.default_message().to_owned(),
            recovery_reason: None,
            should_refresh_media_handles: matches!(
                code,
                BridgeErrorCode::SignedUrlExpired | BridgeErrorCode::StaleMediaHandle
            ),
            should_reset_cursor: matches!(
                code,
                BridgeErrorCode::AuthExpired | BridgeErrorCode::SessionInvalidated
            ),
            is_retryable: matches!(
                code,
                BridgeErrorCode::QueueFull
                    | BridgeErrorCode::RateLimited
                    | BridgeErrorCode::Timeout
                    | BridgeErrorCode::CdnServiceUnavailable
            ),
            http_status: None,
            retry_after_secs: None,
        }
    }

    pub fn from_facade_error(err: FacadeError) -> Self {
        let code = classify_facade_error(err);
        let protocol_code = err.code().as_str().to_owned();
        let recovery_reason = err.recovery_reason().map(RecoveryReasonDto::from);
        let should_refresh_media_handles = err.should_refresh_media_handles();
        let (should_reset_cursor, is_retryable, http_status, retry_after_secs) = match err {
            FacadeError::Photos(photos_err) => {
                let retry_after = match photos_err {
                    PhotosError::RateLimited {
                        retry_after_secs, ..
                    } => retry_after_secs,
                    _ => None,
                };
                (
                    photos_err.should_reset_cursor(),
                    photos_err.is_retryable(),
                    photos_err.http_status(),
                    retry_after,
                )
            }
            FacadeError::Auth(AuthError::RateLimited)
            | FacadeError::Session(SessionError::RateLimited) => (false, true, Some(429), None),
            FacadeError::Auth(AuthError::HttpStatus(status))
            | FacadeError::Session(SessionError::HttpStatus(status)) => {
                (false, false, Some(status), None)
            }
            FacadeError::SessionExpired | FacadeError::SessionInvalidated => {
                (true, false, None, None)
            }
            _ => (false, false, None, None),
        };

        Self {
            code,
            protocol_code,
            message: code.default_message().to_owned(),
            recovery_reason,
            should_refresh_media_handles,
            should_reset_cursor,
            is_retryable,
            http_status,
            retry_after_secs,
        }
    }
}

impl fmt::Display for BridgeErrorDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for BridgeErrorDto {}

fn classify_facade_error(err: FacadeError) -> BridgeErrorCode {
    match err {
        FacadeError::Cancelled => BridgeErrorCode::Cancelled,
        FacadeError::PhotosEndpointUnavailable => BridgeErrorCode::PhotosEndpointUnavailable,
        FacadeError::InvalidEndpoint => BridgeErrorCode::InvalidEndpoint,
        FacadeError::RegionMismatch => BridgeErrorCode::RegionMismatch,
        FacadeError::SessionInvalidated => BridgeErrorCode::SessionInvalidated,
        FacadeError::SessionExpired => BridgeErrorCode::AuthExpired,
        FacadeError::NotAuthenticated => BridgeErrorCode::NotAuthenticated,
        FacadeError::CleanupPending => BridgeErrorCode::CleanupPending,
        FacadeError::StaleMediaHandle => BridgeErrorCode::StaleMediaHandle,
        FacadeError::InvalidInput(_) => BridgeErrorCode::InvalidRequest,
        FacadeError::Policy(_) => BridgeErrorCode::PolicyViolation,
        FacadeError::Transport(t) => map_protocol_code(t.code()),
        FacadeError::Auth(auth_err) => match auth_err {
            AuthError::InvalidCredentials => BridgeErrorCode::InvalidCredentials,
            AuthError::InvalidCode => BridgeErrorCode::InvalidCode,
            AuthError::AccountLocked => BridgeErrorCode::AccountLocked,
            AuthError::WebAuthRequired(_) => BridgeErrorCode::WebAuthRequired,
            AuthError::RateLimited => BridgeErrorCode::RateLimited,
            AuthError::ChallengeExpired => BridgeErrorCode::AuthExpired,
            AuthError::InvalidChallenge => BridgeErrorCode::Parse,
            AuthError::InvalidPhoneSelection => BridgeErrorCode::InvalidRequest,
            AuthError::RegionMismatch => BridgeErrorCode::RegionMismatch,
            AuthError::InvalidState => BridgeErrorCode::StaleAttempt,
            AuthError::Cancelled => BridgeErrorCode::Cancelled,
            AuthError::CryptoFailure => BridgeErrorCode::Unknown,
            AuthError::Policy(_) => BridgeErrorCode::PolicyViolation,
            AuthError::Transport(t) => map_protocol_code(t.code()),
            AuthError::Session(s) => classify_session_error(s),
            AuthError::HttpStatus(_) => map_protocol_code(auth_err.code()),
        },
        FacadeError::Session(session_err) => classify_session_error(session_err),
        FacadeError::Photos(photos_err) => match photos_err {
            PhotosError::Policy(_) => BridgeErrorCode::PolicyViolation,
            PhotosError::Transport(t) => map_protocol_code(t.code()),
            PhotosError::InvalidInput(_) => BridgeErrorCode::InvalidRequest,
            PhotosError::AuthExpired { .. } => BridgeErrorCode::AuthExpired,
            PhotosError::RateLimited { .. } => BridgeErrorCode::RateLimited,
            PhotosError::HttpTimeout { .. } => BridgeErrorCode::Timeout,
            PhotosError::NotFound { .. } => BridgeErrorCode::NotFound,
            PhotosError::QuotaExceeded { .. } => BridgeErrorCode::QuotaExceeded,
            PhotosError::Conflict { .. } => BridgeErrorCode::Conflict,
            PhotosError::BadRequest { .. } => BridgeErrorCode::InvalidRequest,
            PhotosError::HttpStatus { .. } => map_protocol_code(photos_err.code()),
            PhotosError::ZoneMissing => BridgeErrorCode::ZoneMissing,
            PhotosError::Parse | PhotosError::PaginationLoop | PhotosError::PageLimitExceeded => {
                BridgeErrorCode::Parse
            }
            PhotosError::SignedUrlExpired { .. } => BridgeErrorCode::SignedUrlExpired,
            PhotosError::CdnServiceUnavailable => BridgeErrorCode::CdnServiceUnavailable,
            PhotosError::InvalidMediaContent => BridgeErrorCode::InvalidMediaContent,
            PhotosError::MediaTooLarge => BridgeErrorCode::MediaTooLarge,
            PhotosError::MediaSinkFailed => BridgeErrorCode::MediaSinkFailed,
            PhotosError::UnsupportedBinaryFormat => BridgeErrorCode::Parse,
            PhotosError::Cancelled => BridgeErrorCode::Cancelled,
        },
    }
}

fn classify_session_error(err: SessionError) -> BridgeErrorCode {
    match err {
        SessionError::Policy(_) => BridgeErrorCode::PolicyViolation,
        SessionError::InvalidEndpoint(_) => BridgeErrorCode::InvalidEndpoint,
        SessionError::Transport(t) => map_protocol_code(t.code()),
        SessionError::MalformedCookie | SessionError::InvalidValidationResponse => {
            BridgeErrorCode::Parse
        }
        SessionError::MissingRequiredCookies
        | SessionError::AccountMismatch
        | SessionError::SessionExpired => BridgeErrorCode::AuthExpired,
        SessionError::RegionMismatch => BridgeErrorCode::RegionMismatch,
        SessionError::NotAuthenticated => BridgeErrorCode::NotAuthenticated,
        SessionError::SessionInvalidated => BridgeErrorCode::SessionInvalidated,
        SessionError::CleanupPending => BridgeErrorCode::CleanupPending,
        SessionError::Conflict => BridgeErrorCode::Conflict,
        SessionError::RateLimited => BridgeErrorCode::RateLimited,
        SessionError::Cancelled => BridgeErrorCode::Cancelled,
        SessionError::Storage(store_err) => match store_err {
            SessionStoreError::ReadFailed => BridgeErrorCode::StorageReadFailed,
            SessionStoreError::WriteFailed => BridgeErrorCode::StorageWriteFailed,
            SessionStoreError::CommitUncertain => BridgeErrorCode::StorageCommitUncertain,
            SessionStoreError::CleanupFailed => BridgeErrorCode::StorageCleanupFailed,
        },
        SessionError::HttpStatus(_) => map_protocol_code(err.code()),
    }
}

const fn map_protocol_code(code: ErrorCode) -> BridgeErrorCode {
    match code {
        ErrorCode::AuthExpired
        | ErrorCode::NativeAuthExpired
        | ErrorCode::NativeAccountMismatch => BridgeErrorCode::AuthExpired,
        ErrorCode::NotFound => BridgeErrorCode::NotFound,
        ErrorCode::RateLimited => BridgeErrorCode::RateLimited,
        ErrorCode::Timeout => BridgeErrorCode::Timeout,
        ErrorCode::Network => BridgeErrorCode::Network,
        ErrorCode::Parse => BridgeErrorCode::Parse,
        ErrorCode::ZoneMissing => BridgeErrorCode::ZoneMissing,
        ErrorCode::Cancelled => BridgeErrorCode::Cancelled,
        ErrorCode::Conflict => BridgeErrorCode::Conflict,
        ErrorCode::QuotaExceeded => BridgeErrorCode::QuotaExceeded,
        ErrorCode::InvalidCredentials => BridgeErrorCode::InvalidCredentials,
        ErrorCode::InvalidCode => BridgeErrorCode::InvalidCode,
        ErrorCode::WebAuthRequired => BridgeErrorCode::WebAuthRequired,
        ErrorCode::AccountLocked => BridgeErrorCode::AccountLocked,
        ErrorCode::PolicyViolation => BridgeErrorCode::PolicyViolation,
        ErrorCode::Unknown
        | ErrorCode::RegionUploadLimit
        | ErrorCode::NativeUnavailable
        | ErrorCode::NativeUploadFailed => BridgeErrorCode::Unknown,
    }
}

/// Static fallback JSON envelope used if serialization or panic recovery ever fails.
/// Contains zero dynamic or sensitive content and is guaranteed valid UTF-8 under 1 MiB.
pub fn internal_panic_envelope_bytes() -> Vec<u8> {
    format!(
        r#"{{"schemaVersion":{DTO_SCHEMA_VERSION},"ok":false,"committed":false,"cancelledAfterCommit":false,"error":{{"code":"INTERNAL_PANIC","protocolCode":"UNKNOWN","message":"Native bridge encountered an internal failure.","shouldRefreshMediaHandles":false,"shouldResetCursor":false,"isRetryable":false}}}}"#
    )
    .into_bytes()
}
