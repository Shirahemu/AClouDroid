//! Fail-closed HTTPS transport for the AClouDroid Rust suite.
//!
//! All outbound requests require an [`icloud_policy::ValidatedUrl`] with an explicit
//! [`icloud_policy::RequestScope`]. This crate enforces explicit TLS 1.2/1.3 certificate
//! verification, pinned public-IP DNS resolution, validated redirects, strict cross-origin
//! header stripping, finite timeouts, cooperative cancellation, and bounded response reading.
#![forbid(unsafe_code)]

mod auth;
mod body;
mod cancel;
mod client;
mod config;
mod connector;
mod dns;
mod error;
mod headers;
mod request;

#[cfg(test)]
mod tests;

pub use crate::auth::{
    AuthEndpoint, AuthMethod, AuthRequest, AuthRequestBuilder, AuthResponseHeaders,
    AuthSessionHeaders, ICLOUD_WEB_WIDGET_KEY,
};
pub use crate::body::{
    BoundedResponseStream, ContentRange, MAX_RETRY_AFTER, Response, ResponseHead,
};
pub use crate::cancel::CancellationToken;
pub use crate::client::Transport;
pub use crate::config::{BodyLimits, TimeoutConfig, TransportConfig};
pub use crate::dns::{filter_public_addrs, is_public_ip, is_public_ipv4, is_public_ipv6};
pub use crate::error::{TimeoutStage, TransportError};
pub use crate::headers::{
    AppleHeaderName, SafeHeaderName, SafeHeaders, SecretValue, SessionCredentials,
};
pub use crate::request::{Method, Request, RequestBody, RequestBuilder, ResponseEncodingPolicy};
