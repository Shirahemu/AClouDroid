//! Configuration and finite bounds for [`crate::Transport`].

use std::time::Duration;

use crate::error::TransportError;

/// Explicit finite timeout bounds for every phase of a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeoutConfig {
    pub dns: Duration,
    pub connect: Duration,
    pub tls_handshake: Duration,
    pub response_headers: Duration,
    pub body_idle: Duration,
    pub total: Duration,
}

impl TimeoutConfig {
    /// Upper bound for any single phase timeout (5 minutes).
    pub const MAX_STAGE_TIMEOUT: Duration = Duration::from_secs(300);
    /// Upper bound for the overall request deadline (1 hour).
    pub const MAX_TOTAL_TIMEOUT: Duration = Duration::from_secs(3600);

    /// Validates that every timeout is strictly positive and within safe finite bounds.
    pub fn validate(&self) -> Result<(), TransportError> {
        let stages = [
            self.dns,
            self.connect,
            self.tls_handshake,
            self.response_headers,
            self.body_idle,
        ];
        if stages
            .iter()
            .any(|d| d.is_zero() || *d > Self::MAX_STAGE_TIMEOUT)
        {
            return Err(TransportError::InvalidRequest);
        }
        if self.total.is_zero() || self.total > Self::MAX_TOTAL_TIMEOUT {
            return Err(TransportError::InvalidRequest);
        }
        Ok(())
    }
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            dns: Duration::from_secs(5),
            connect: Duration::from_secs(10),
            tls_handshake: Duration::from_secs(10),
            response_headers: Duration::from_secs(15),
            body_idle: Duration::from_secs(30),
            total: Duration::from_secs(60),
        }
    }
}

/// Explicit size limits for request and response bodies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyLimits {
    /// Maximum allowed request payload size in bytes.
    pub max_request_bytes: usize,
    /// Maximum allowed response payload size in bytes (applies to decompressed bytes).
    pub max_response_bytes: u64,
    /// Maximum allowed error/non-2xx response body size.
    pub max_error_response_bytes: u64,
}

impl BodyLimits {
    /// Validates that size limits are non-zero.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.max_request_bytes == 0
            || self.max_response_bytes == 0
            || self.max_error_response_bytes == 0
        {
            return Err(TransportError::InvalidRequest);
        }
        Ok(())
    }
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self {
            max_request_bytes: 4 * 1024 * 1024,
            max_response_bytes: 16 * 1024 * 1024,
            max_error_response_bytes: 1024 * 1024,
        }
    }
}

/// Top-level transport configuration.
///
/// Deliberately omits proxy overrides, TLS verification overrides, cookie jars, and
/// arbitrary default headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportConfig {
    pub timeouts: TimeoutConfig,
    pub limits: BodyLimits,
    /// Maximum number of validated redirects to follow (clamped to `icloud-policy`'s cap of 5).
    pub max_redirects: usize,
}

impl TransportConfig {
    /// Hard upper bound enforced in alignment with `icloud-policy`.
    pub const MAX_ALLOWED_REDIRECTS: usize = 5;

    /// Validates all nested configuration fields.
    pub fn validate(&self) -> Result<(), TransportError> {
        self.timeouts.validate()?;
        self.limits.validate()?;
        if self.max_redirects > Self::MAX_ALLOWED_REDIRECTS {
            return Err(TransportError::InvalidRequest);
        }
        Ok(())
    }
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            timeouts: TimeoutConfig::default(),
            limits: BodyLimits::default(),
            max_redirects: Self::MAX_ALLOWED_REDIRECTS,
        }
    }
}
