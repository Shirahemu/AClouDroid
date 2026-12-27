//! Structured transport errors.
//!
//! `Debug` and `Display` intentionally omit URLs, signed query strings, header values,
//! response payloads, private IDs, and raw transport error source chains.

use std::fmt;

use icloud_policy::Violation;
use icloud_types::ErrorCode;

/// Phase of a request where a finite timeout elapsed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeoutStage {
    Dns,
    Connect,
    TlsHandshake,
    ResponseHeaders,
    BodyIdle,
    Total,
}

impl fmt::Display for TimeoutStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dns => "DNS resolution",
            Self::Connect => "TCP connection",
            Self::TlsHandshake => "TLS handshake",
            Self::ResponseHeaders => "response headers",
            Self::BodyIdle => "response body idle",
            Self::Total => "overall request",
        })
    }
}

/// Fail-closed transport error carrying only structured, non-sensitive variants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    Policy(Violation),
    CredentialsNotAllowedInScope,
    AuthScopeRequiresAuthRequest,
    AuthRedirectBlocked,
    ForbiddenHeader,
    InvalidHeader,
    InvalidRequest,
    UnsupportedMethod,
    RequestBodyTooLarge,
    RedirectMissingLocation,
    RedirectInvalidLocation,
    RedirectMethodNotAllowed,
    CrossOriginBodyReplayBlocked,
    BlockedAddress,
    DnsResolutionFailed,
    ConnectFailed,
    TlsHandshakeFailed,
    ProtocolError,
    StreamTruncated,
    ResponseTooLarge,
    UnsupportedEncoding,
    Timeout(TimeoutStage),
    Cancelled,
}

impl TransportError {
    /// Maps this transport error to the shared stable protocol error code.
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::Policy(v) => v.code(),
            Self::CredentialsNotAllowedInScope
            | Self::AuthScopeRequiresAuthRequest
            | Self::AuthRedirectBlocked
            | Self::ForbiddenHeader
            | Self::InvalidHeader
            | Self::InvalidRequest
            | Self::UnsupportedMethod
            | Self::RequestBodyTooLarge
            | Self::RedirectMissingLocation
            | Self::RedirectInvalidLocation
            | Self::RedirectMethodNotAllowed
            | Self::CrossOriginBodyReplayBlocked
            | Self::BlockedAddress => ErrorCode::PolicyViolation,
            Self::DnsResolutionFailed
            | Self::ConnectFailed
            | Self::TlsHandshakeFailed
            | Self::ProtocolError
            | Self::StreamTruncated => ErrorCode::Network,
            Self::ResponseTooLarge | Self::UnsupportedEncoding => ErrorCode::Parse,
            Self::Timeout(_) => ErrorCode::Timeout,
            Self::Cancelled => ErrorCode::Cancelled,
        }
    }
}

impl From<Violation> for TransportError {
    fn from(value: Violation) -> Self {
        Self::Policy(value)
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(v) => write!(f, "Policy violation: {v}"),
            Self::CredentialsNotAllowedInScope => {
                f.write_str("Session credentials are not permitted in CookieFree scope")
            }
            Self::AuthScopeRequiresAuthRequest => {
                f.write_str("Auth-scoped URLs must be executed via AuthRequest")
            }
            Self::AuthRedirectBlocked => {
                f.write_str("Redirects are not permitted for authentication requests")
            }
            Self::ForbiddenHeader => f.write_str("Header override is not permitted"),
            Self::InvalidHeader => f.write_str("Header name or value is invalid"),
            Self::InvalidRequest => f.write_str("Request configuration is invalid"),
            Self::UnsupportedMethod => f.write_str("HTTP method is not supported"),
            Self::RequestBodyTooLarge => f.write_str("Request body exceeds the configured limit"),
            Self::RedirectMissingLocation => {
                f.write_str("Redirect response is missing a Location header")
            }
            Self::RedirectInvalidLocation => {
                f.write_str("Redirect Location header is invalid or non-ASCII")
            }
            Self::RedirectMethodNotAllowed => {
                f.write_str("Redirect status is not permitted for this HTTP method")
            }
            Self::CrossOriginBodyReplayBlocked => {
                f.write_str("Cross-origin redirect cannot replay a non-idempotent request or body")
            }
            Self::BlockedAddress => {
                f.write_str("Destination resolved only to non-public network addresses")
            }
            Self::DnsResolutionFailed => f.write_str("DNS resolution failed"),
            Self::ConnectFailed => f.write_str("TCP connection failed"),
            Self::TlsHandshakeFailed => f.write_str("TLS verification or handshake failed"),
            Self::ProtocolError => f.write_str("HTTP protocol error"),
            Self::StreamTruncated => f.write_str("Response stream ended before completion"),
            Self::ResponseTooLarge => f.write_str("Response exceeded the configured size limit"),
            Self::UnsupportedEncoding => f.write_str("Response content encoding is not supported"),
            Self::Timeout(stage) => write!(f, "Request timed out during {stage}"),
            Self::Cancelled => f.write_str("Request was cancelled"),
        }
    }
}

impl std::error::Error for TransportError {}
