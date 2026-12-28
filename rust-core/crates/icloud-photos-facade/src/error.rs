//! Privacy-safe, structured errors for the JNI-facing account/Photos facade.
//!
//! `Debug` and `Display` intentionally omit raw cookies, HTTP headers, DSIDs, signed CDN
//! URLs, `ckdatabasews` endpoint URLs, filenames, and raw Apple payloads.

use std::fmt;

use icloud_auth::{AuthError, RecoveryReason};
use icloud_photos::PhotosError;
use icloud_policy::Violation;
use icloud_session::SessionError;
use icloud_transport::TransportError;
use icloud_types::ErrorCode;

/// Fail-closed facade error mapped to the shared stable English [`ErrorCode`] vocabulary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FacadeError {
    /// Authentication state machine failure (credentials, 2FA, recovery gate, rate limit).
    Auth(AuthError),
    /// Session lifecycle failure (missing cookies, expired, invalidated, cleanup pending).
    Session(SessionError),
    /// Read-only Photos service failure (CloudKit error, pagination, media validation).
    Photos(PhotosError),
    /// Policy rejection before network I/O.
    Policy(Violation),
    /// Transport failure.
    Transport(TransportError),
    /// Account has no validated `ckdatabasews` endpoint available for Photos operations.
    PhotosEndpointUnavailable,
    /// Discovered or supplied Photos service endpoint failed region/host/path validation.
    InvalidEndpoint,
    /// Explicit region mismatch between facade, seed, session, or endpoint.
    RegionMismatch,
    /// Active session binding `(dsid, generation)` changed due to logout, revocation, or
    /// account switch while work was in flight or before publishing results.
    SessionInvalidated,
    /// Session expired (e.g. confirmed HTTP 401/421) and was atomically revoked.
    SessionExpired,
    /// No active authenticated session is established.
    NotAuthenticated,
    /// Previous logout cleanup is incomplete; caller must retry cleanup before continuing.
    CleanupPending,
    /// Opaque [`crate::MediaHandle`] is unknown, evicted, or belongs to a different generation.
    StaleMediaHandle,
    /// Caller input or facade configuration is invalid.
    InvalidInput(&'static str),
    /// Operation was cooperatively cancelled.
    Cancelled,
}

impl FacadeError {
    /// Maps this facade error to the stable English protocol [`ErrorCode`].
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::Auth(err) => err.code(),
            Self::Session(err) => err.code(),
            Self::Photos(err) => err.code(),
            Self::Policy(v) => v.code(),
            Self::Transport(err) => err.code(),
            Self::PhotosEndpointUnavailable => ErrorCode::ZoneMissing,
            Self::InvalidEndpoint => ErrorCode::PolicyViolation,
            Self::RegionMismatch
            | Self::SessionInvalidated
            | Self::SessionExpired
            | Self::NotAuthenticated => ErrorCode::AuthExpired,
            Self::CleanupPending => ErrorCode::Conflict,
            Self::StaleMediaHandle | Self::InvalidInput(_) => ErrorCode::Unknown,
            Self::Cancelled => ErrorCode::Cancelled,
        }
    }

    /// Returns the recovery reason when authentication requires explicit user-driven web recovery.
    pub const fn recovery_reason(self) -> Option<RecoveryReason> {
        match self {
            Self::Auth(AuthError::WebAuthRequired(reason)) => Some(reason),
            _ => None,
        }
    }

    /// Returns `true` when the error indicates a signed CDN media URL expired (`403`/`410`)
    /// and the caller should refresh media handles via `refresh_asset_urls` without rebuilding
    /// the iCloud session.
    pub const fn should_refresh_media_handles(self) -> bool {
        matches!(self, Self::Photos(err) if err.should_refresh_signed_url())
            || matches!(self, Self::StaleMediaHandle)
    }
}

impl From<AuthError> for FacadeError {
    fn from(value: AuthError) -> Self {
        match value {
            AuthError::Cancelled => Self::Cancelled,
            AuthError::RegionMismatch => Self::RegionMismatch,
            AuthError::Session(err) => Self::from(err),
            other => Self::Auth(other),
        }
    }
}

impl From<SessionError> for FacadeError {
    fn from(value: SessionError) -> Self {
        match value {
            SessionError::Cancelled => Self::Cancelled,
            SessionError::RegionMismatch => Self::RegionMismatch,
            SessionError::SessionExpired => Self::SessionExpired,
            SessionError::SessionInvalidated => Self::SessionInvalidated,
            SessionError::NotAuthenticated => Self::NotAuthenticated,
            SessionError::CleanupPending => Self::CleanupPending,
            SessionError::InvalidEndpoint(_) => Self::InvalidEndpoint,
            SessionError::Policy(v) => Self::Policy(v),
            SessionError::Transport(t) => Self::from(t),
            other => Self::Session(other),
        }
    }
}

impl From<PhotosError> for FacadeError {
    fn from(value: PhotosError) -> Self {
        match value {
            PhotosError::Cancelled => Self::Cancelled,
            PhotosError::Policy(v) => Self::Policy(v),
            PhotosError::Transport(t) => Self::from(t),
            other => Self::Photos(other),
        }
    }
}

impl From<Violation> for FacadeError {
    fn from(value: Violation) -> Self {
        Self::Policy(value)
    }
}

impl From<TransportError> for FacadeError {
    fn from(value: TransportError) -> Self {
        match value {
            TransportError::Cancelled => Self::Cancelled,
            TransportError::Policy(v) => Self::Policy(v),
            other => Self::Transport(other),
        }
    }
}

impl fmt::Display for FacadeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auth(err) => write!(f, "{err}"),
            Self::Session(err) => write!(f, "{err}"),
            Self::Photos(err) => write!(f, "{err}"),
            Self::Policy(v) => write!(f, "Policy violation: {v}"),
            Self::Transport(err) => write!(f, "Transport error: {err}"),
            Self::PhotosEndpointUnavailable => {
                f.write_str("iCloud Photos service endpoint is unavailable for this session")
            }
            Self::InvalidEndpoint => {
                f.write_str("iCloud Photos service endpoint failed policy validation")
            }
            Self::RegionMismatch => {
                f.write_str("Account or endpoint does not match the explicitly selected region")
            }
            Self::SessionInvalidated => {
                f.write_str("Session was invalidated while the operation was in flight")
            }
            Self::SessionExpired => f.write_str("Your session has expired"),
            Self::NotAuthenticated => f.write_str("No active authenticated session"),
            Self::CleanupPending => f.write_str(
                "Previous logout cleanup is incomplete; retry cleanup before signing in",
            ),
            Self::StaleMediaHandle => {
                f.write_str("Media handle is stale or no longer valid for the active session")
            }
            Self::InvalidInput(msg) => write!(f, "Invalid input: {msg}"),
            Self::Cancelled => f.write_str("Operation was cancelled"),
        }
    }
}

impl std::error::Error for FacadeError {}
