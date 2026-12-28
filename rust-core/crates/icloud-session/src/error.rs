//! Structured, non-sensitive session errors mapped to [`icloud_types::ErrorCode`].

use std::fmt;

use icloud_policy::Violation;
use icloud_transport::TransportError;
use icloud_types::{ErrorCode, classify_http_status};

/// Storage-layer failure kind. Never includes secret payloads or file paths.
///
/// Implementations of [`crate::SessionStore::save_atomic`] MUST distinguish:
/// - [`Self::WriteFailed`]: **known-no-commit** — failure occurred strictly before atomic
///   replacement (e.g., staging/encryption/temp-write failure); the previous durable record
///   is proven unchanged.
/// - [`Self::CommitUncertain`]: **commit uncertain** — atomic rename may have occurred, or
///   post-rename `fsync`/confirmation failed so durable state cannot be proven. Callers must
///   treat the session as fail-closed `CleanupPending`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionStoreError {
    ReadFailed,
    WriteFailed,
    CommitUncertain,
    CleanupFailed,
}

impl fmt::Display for SessionStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReadFailed => "Failed to read persisted session state",
            Self::WriteFailed => "Failed to persist session state before commit",
            Self::CommitUncertain => {
                "Session persistence confirmation failed; cleanup is required before continuing"
            }
            Self::CleanupFailed => "Failed to complete session cleanup",
        })
    }
}

impl std::error::Error for SessionStoreError {}

/// Fail-closed session lifecycle error.
///
/// `Debug` and `Display` intentionally omit cookies, DSIDs, URLs, and server payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    Policy(Violation),
    Transport(TransportError),
    MalformedCookie,
    MissingRequiredCookies,
    InvalidValidationResponse,
    InvalidEndpoint(Violation),
    RegionMismatch,
    AccountMismatch,
    SessionExpired,
    NotAuthenticated,
    SessionInvalidated,
    CleanupPending,
    Conflict,
    RateLimited,
    Cancelled,
    Storage(SessionStoreError),
    HttpStatus(u16),
}

impl SessionError {
    /// Maps this error to the shared stable English protocol error code.
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::Policy(v) | Self::InvalidEndpoint(v) => v.code(),
            Self::Transport(err) => err.code(),
            Self::MalformedCookie | Self::InvalidValidationResponse => ErrorCode::Parse,
            Self::MissingRequiredCookies
            | Self::RegionMismatch
            | Self::AccountMismatch
            | Self::SessionExpired
            | Self::NotAuthenticated
            | Self::SessionInvalidated => ErrorCode::AuthExpired,
            Self::CleanupPending | Self::Conflict => ErrorCode::Conflict,
            Self::RateLimited => ErrorCode::RateLimited,
            Self::Cancelled => ErrorCode::Cancelled,
            Self::Storage(_) => ErrorCode::Unknown,
            Self::HttpStatus(status) => match classify_http_status(status) {
                Some(code) => code,
                None => ErrorCode::Unknown,
            },
        }
    }
}

impl From<Violation> for SessionError {
    fn from(value: Violation) -> Self {
        Self::Policy(value)
    }
}

impl From<TransportError> for SessionError {
    fn from(value: TransportError) -> Self {
        if value == TransportError::Cancelled {
            Self::Cancelled
        } else {
            Self::Transport(value)
        }
    }
}

impl From<SessionStoreError> for SessionError {
    fn from(value: SessionStoreError) -> Self {
        Self::Storage(value)
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(v) => write!(f, "Policy violation: {v}"),
            Self::Transport(err) => write!(f, "Transport error: {err}"),
            Self::MalformedCookie => f.write_str("Session cookie data is malformed"),
            Self::MissingRequiredCookies => {
                f.write_str("Required iCloud session cookies are missing")
            }
            Self::InvalidValidationResponse => {
                f.write_str("Session validation response is missing required fields or is invalid")
            }
            Self::InvalidEndpoint(v) => write!(f, "Service endpoint failed policy validation: {v}"),
            Self::RegionMismatch => {
                f.write_str("Session does not match the explicitly selected account region")
            }
            Self::AccountMismatch => {
                f.write_str("Session operation does not match the bound account")
            }
            Self::SessionExpired => f.write_str("Your session has expired"),
            Self::NotAuthenticated => f.write_str("No active authenticated session"),
            Self::SessionInvalidated => {
                f.write_str("Session was invalidated while an operation was in flight")
            }
            Self::CleanupPending => f.write_str(
                "Previous logout cleanup is incomplete; retry cleanup before signing in",
            ),
            Self::Conflict => f.write_str("Session state conflict"),
            Self::RateLimited => f.write_str("Too many session requests; please try again later"),
            Self::Cancelled => f.write_str("Session operation was cancelled"),
            Self::Storage(err) => write!(f, "Session storage error: {err}"),
            Self::HttpStatus(status) => write!(f, "Session endpoint returned HTTP {status}"),
        }
    }
}

impl std::error::Error for SessionError {}
