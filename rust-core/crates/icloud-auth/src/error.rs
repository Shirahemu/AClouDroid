//! Structured, non-sensitive authentication errors mapped to [`icloud_types::ErrorCode`].

use std::fmt;

use icloud_policy::Violation;
use icloud_session::SessionError;
use icloud_transport::TransportError;
use icloud_types::{ErrorCode, classify_http_status};

/// Explicit reason why direct web SRP authentication failed closed with `WEB_AUTH_REQUIRED`.
///
/// Unsupported interactive challenges are never bypassed or solved programmatically; callers
/// may offer explicit user-driven recovery in an official interactive web flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryReason {
    HashcashChallenge,
    InteractiveChallengeGate,
    UnsupportedProtocol,
    IncompleteChallenge,
    ServerRequestedWebAuth,
}

impl fmt::Display for RecoveryReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::HashcashChallenge => "Apple returned an anti-bot challenge",
            Self::InteractiveChallengeGate => {
                "Apple requires interactive web verification (CAPTCHA, Passkey, or security gate)"
            }
            Self::UnsupportedProtocol => "Apple requested an unsupported SRP protocol variant",
            Self::IncompleteChallenge => "Apple returned an incomplete authentication challenge",
            Self::ServerRequestedWebAuth => "Apple requires interactive web sign-in",
        })
    }
}

/// Fail-closed authentication error carrying only stable English diagnostics.
///
/// `Debug` and `Display` never include passwords, Apple IDs, verification codes, tokens,
/// cookies, or raw Apple response bodies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    InvalidCredentials,
    InvalidCode,
    AccountLocked,
    WebAuthRequired(RecoveryReason),
    RateLimited,
    ChallengeExpired,
    InvalidChallenge,
    InvalidPhoneSelection,
    RegionMismatch,
    InvalidState,
    Cancelled,
    CryptoFailure,
    Policy(Violation),
    Transport(TransportError),
    Session(SessionError),
    HttpStatus(u16),
}

impl AuthError {
    /// Maps this authentication error to the shared stable English [`ErrorCode`].
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::InvalidCredentials => ErrorCode::InvalidCredentials,
            Self::InvalidCode => ErrorCode::InvalidCode,
            Self::AccountLocked => ErrorCode::AccountLocked,
            Self::WebAuthRequired(_) => ErrorCode::WebAuthRequired,
            Self::RateLimited => ErrorCode::RateLimited,
            Self::ChallengeExpired | Self::RegionMismatch => ErrorCode::AuthExpired,
            Self::InvalidChallenge => ErrorCode::Parse,
            Self::InvalidPhoneSelection | Self::InvalidState | Self::CryptoFailure => {
                ErrorCode::Unknown
            }
            Self::Cancelled => ErrorCode::Cancelled,
            Self::Policy(v) => v.code(),
            Self::Transport(err) => err.code(),
            Self::Session(err) => err.code(),
            Self::HttpStatus(status) => match classify_http_status(status) {
                Some(code) => code,
                None => ErrorCode::Unknown,
            },
        }
    }
}

impl From<Violation> for AuthError {
    fn from(value: Violation) -> Self {
        Self::Policy(value)
    }
}

impl From<TransportError> for AuthError {
    fn from(value: TransportError) -> Self {
        if value == TransportError::Cancelled {
            Self::Cancelled
        } else {
            Self::Transport(value)
        }
    }
}

impl From<SessionError> for AuthError {
    fn from(value: SessionError) -> Self {
        match value {
            SessionError::Cancelled => Self::Cancelled,
            SessionError::RegionMismatch => Self::RegionMismatch,
            other => Self::Session(other),
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentials => f.write_str("The account credentials were rejected"),
            Self::InvalidCode => f.write_str("The verification code was rejected or has expired"),
            Self::AccountLocked => f.write_str("The account is locked or disabled"),
            Self::WebAuthRequired(reason) => {
                write!(f, "Additional authentication is required: {reason}")
            }
            Self::RateLimited => f.write_str("Too many attempts; please try again later"),
            Self::ChallengeExpired => {
                f.write_str("The authentication challenge expired; please sign in again")
            }
            Self::InvalidChallenge => {
                f.write_str("The server returned a malformed authentication challenge")
            }
            Self::InvalidPhoneSelection => {
                f.write_str("The selected trusted phone number is not available for this challenge")
            }
            Self::RegionMismatch => {
                f.write_str("The account does not belong to the explicitly selected region")
            }
            Self::InvalidState => {
                f.write_str("The authentication operation is not valid in the current state")
            }
            Self::Cancelled => f.write_str("Authentication was cancelled"),
            Self::CryptoFailure => f.write_str("Cryptographic authentication setup failed"),
            Self::Policy(v) => write!(f, "Policy violation: {v}"),
            Self::Transport(err) => write!(f, "Transport error: {err}"),
            Self::Session(err) => write!(f, "Session error: {err}"),
            Self::HttpStatus(status) => write!(f, "Authentication server returned HTTP {status}"),
        }
    }
}

impl std::error::Error for AuthError {}
