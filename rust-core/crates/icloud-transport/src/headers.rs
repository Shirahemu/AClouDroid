//! Validated public headers and redacted, zeroized session credentials.

use std::fmt;

use http::header::{HeaderName, HeaderValue};
use icloud_types::Region;
use zeroize::Zeroize;

use crate::error::TransportError;

const MAX_HEADER_VALUE_LEN: usize = 8192;
const MAX_SAFE_HEADERS: usize = 16;
const MAX_APPLE_HEADERS: usize = 8;

/// Sensitive string value that is redacted in `Debug` and zeroized on drop.
///
/// Deliberately does not implement `Clone` or `Display` to prevent accidental duplication
/// or formatting into logs and error messages.
///
/// Zeroization clears the owned `String` buffer on drop, but cannot scrub copies made
/// outside this wrapper (for example in `http::HeaderValue`, hyper/TLS I/O buffers,
/// kernel socket buffers, or allocator reallocations before wrapping).
pub struct SecretValue {
    inner: String,
}

impl SecretValue {
    /// Validates and wraps a sensitive header value.
    pub fn new(value: impl Into<String>) -> Result<Self, TransportError> {
        let s = value.into();
        validate_header_value(&s)?;
        Ok(Self { inner: s })
    }

    /// Explicitly accesses the underlying secret string for wire serialization or
    /// caller-owned session storage.
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// Converts this secret into an `http::HeaderValue` marked sensitive so HTTP/2 HPACK
    /// encoders do not index it and `HeaderMap` debug output redacts it.
    pub(crate) fn to_sensitive_header_value(&self) -> Result<HeaderValue, TransportError> {
        let mut hv =
            HeaderValue::from_str(&self.inner).map_err(|_| TransportError::InvalidHeader)?;
        hv.set_sensitive(true);
        Ok(hv)
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Strictly allowlisted non-credential HTTP headers that callers may attach.
///
/// Framing, routing, host, connection, encoding, credential, origin, referer, and
/// arbitrary `X-*` headers are excluded by construction.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SafeHeaderName {
    Accept,
    AcceptLanguage,
    CacheControl,
    IfModifiedSince,
    IfNoneMatch,
    IfMatch,
    Range,
    UserAgent,
}

impl SafeHeaderName {
    /// Canonical lowercase wire header name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::AcceptLanguage => "accept-language",
            Self::CacheControl => "cache-control",
            Self::IfModifiedSince => "if-modified-since",
            Self::IfNoneMatch => "if-none-match",
            Self::IfMatch => "if-match",
            Self::Range => "range",
            Self::UserAgent => "user-agent",
        }
    }

    /// Whether this header may be forwarded across origins on a validated redirect.
    ///
    /// Only `Accept` and `Range` are forwarded cross-origin. Conditionals (`If-Match`,
    /// `If-None-Match`, `If-Modified-Since`), language (`Accept-Language`), and metadata
    /// (`Cache-Control`, `User-Agent`) are stripped on cross-origin transitions.
    pub const fn allowed_cross_origin(self) -> bool {
        matches!(self, Self::Accept | Self::Range)
    }

    /// Parses a header name string, rejecting forbidden overrides and invalid tokens.
    pub fn parse(raw: &str) -> Result<Self, TransportError> {
        validate_header_name_syntax(raw)?;
        let lower = raw.to_ascii_lowercase();
        match lower.as_str() {
            "accept" => Ok(Self::Accept),
            "accept-language" => Ok(Self::AcceptLanguage),
            "cache-control" => Ok(Self::CacheControl),
            "if-modified-since" => Ok(Self::IfModifiedSince),
            "if-none-match" => Ok(Self::IfNoneMatch),
            "if-match" => Ok(Self::IfMatch),
            "range" => Ok(Self::Range),
            "user-agent" => Ok(Self::UserAgent),
            _ => Err(TransportError::ForbiddenHeader),
        }
    }

    pub(crate) fn to_header_name(self) -> HeaderName {
        HeaderName::from_static(self.as_str())
    }
}

/// Validated collection of non-credential caller headers.
///
/// `Debug` prints only configured header names and redacts all header values.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct SafeHeaders {
    entries: Vec<(SafeHeaderName, String)>,
}

impl SafeHeaders {
    /// Creates an empty safe header set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets or replaces a validated safe header.
    pub fn insert(
        &mut self,
        name: SafeHeaderName,
        value: impl Into<String>,
    ) -> Result<(), TransportError> {
        let val = value.into();
        validate_header_value(&val)?;
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| *k == name) {
            *existing = val;
            return Ok(());
        }
        if self.entries.len() >= MAX_SAFE_HEADERS {
            return Err(TransportError::InvalidRequest);
        }
        self.entries.push((name, val));
        Ok(())
    }

    /// Parses a raw header name and inserts it only if it is on the safe allowlist.
    pub fn insert_checked(
        &mut self,
        raw_name: &str,
        value: impl Into<String>,
    ) -> Result<(), TransportError> {
        let name = SafeHeaderName::parse(raw_name)?;
        self.insert(name, value)
    }

    /// Iterates over all configured headers.
    pub fn iter(&self) -> impl Iterator<Item = (SafeHeaderName, &str)> {
        self.entries.iter().map(|(k, v)| (*k, v.as_str()))
    }

    /// Returns `true` if a `Range` header is present.
    pub fn has_range(&self) -> bool {
        self.entries
            .iter()
            .any(|(k, _)| *k == SafeHeaderName::Range)
    }

    /// Returns a filtered copy containing only headers allowlisted for cross-origin hops.
    pub fn retain_cross_origin(&self) -> Self {
        Self {
            entries: self
                .entries
                .iter()
                .filter(|(k, _)| k.allowed_cross_origin())
                .cloned()
                .collect(),
        }
    }
}

impl fmt::Debug for SafeHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.entries.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("SafeHeaders")
            .field("names", &names)
            .finish()
    }
}

/// Validated Apple/iCloud session header name (`x-apple-*` or `x-icloud-*`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct AppleHeaderName {
    name: String,
}

impl AppleHeaderName {
    /// Validates an Apple-scoped credential/session header name.
    pub fn parse(raw: &str) -> Result<Self, TransportError> {
        validate_header_name_syntax(raw)?;
        let lower = raw.to_ascii_lowercase();
        if !(lower.starts_with("x-apple-") || lower.starts_with("x-icloud-")) {
            return Err(TransportError::ForbiddenHeader);
        }
        if lower.len() > 64 {
            return Err(TransportError::InvalidHeader);
        }
        Ok(Self { name: lower })
    }

    pub fn as_str(&self) -> &str {
        &self.name
    }

    pub(crate) fn to_header_name(&self) -> Result<HeaderName, TransportError> {
        HeaderName::from_bytes(self.name.as_bytes()).map_err(|_| TransportError::InvalidHeader)
    }
}

/// Per-request session credentials attached only when `RequestScope::Session(_)` is active.
///
/// Deliberately non-`Clone` and redacted in `Debug`. All secret values are zeroized on drop
/// and marked sensitive when serialized to wire headers.
#[derive(Default)]
pub struct SessionCredentials {
    cookie: Option<SecretValue>,
    authorization: Option<SecretValue>,
    apple_headers: Vec<(AppleHeaderName, SecretValue)>,
    attach_region_origin: bool,
}

impl SessionCredentials {
    /// Creates an empty session credential bundle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a `Cookie` header value (never persisted in any cookie jar).
    pub fn with_cookie(mut self, cookie: SecretValue) -> Self {
        self.cookie = Some(cookie);
        self
    }

    /// Attaches an `Authorization` header value.
    pub fn with_authorization(mut self, authorization: SecretValue) -> Self {
        self.authorization = Some(authorization);
        self
    }

    /// Attaches an explicit Apple/iCloud session header (e.g. `x-apple-webauth-...`).
    pub fn with_apple_header(
        mut self,
        name: AppleHeaderName,
        value: SecretValue,
    ) -> Result<Self, TransportError> {
        if self.apple_headers.len() >= MAX_APPLE_HEADERS {
            return Err(TransportError::InvalidRequest);
        }
        if let Some((_, existing)) = self.apple_headers.iter_mut().find(|(k, _)| k == &name) {
            *existing = value;
        } else {
            self.apple_headers.push((name, value));
        }
        Ok(self)
    }

    /// Enables attaching the canonical regional `Origin` and `Referer` headers
    /// (`https://www.icloud.com` or `https://www.icloud.com.cn`) on same-origin session hops.
    pub fn with_region_origin(mut self, enabled: bool) -> Self {
        self.attach_region_origin = enabled;
        self
    }

    pub(crate) fn cookie(&self) -> Option<&SecretValue> {
        self.cookie.as_ref()
    }

    pub(crate) fn authorization(&self) -> Option<&SecretValue> {
        self.authorization.as_ref()
    }

    pub(crate) fn apple_headers(&self) -> &[(AppleHeaderName, SecretValue)] {
        &self.apple_headers
    }

    pub(crate) fn attach_region_origin(&self) -> bool {
        self.attach_region_origin
    }
}

impl fmt::Debug for SessionCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCredentials")
            .field("has_cookie", &self.cookie.is_some())
            .field("has_authorization", &self.authorization.is_some())
            .field("apple_header_count", &self.apple_headers.len())
            .field("attach_region_origin", &self.attach_region_origin)
            .finish()
    }
}

pub(crate) const fn region_origin_referer(region: Region) -> (&'static str, &'static str) {
    match region {
        Region::Global => ("https://www.icloud.com", "https://www.icloud.com/"),
        Region::MainlandChina => ("https://www.icloud.com.cn", "https://www.icloud.com.cn/"),
    }
}

fn validate_header_name_syntax(raw: &str) -> Result<(), TransportError> {
    if raw.is_empty() || raw.len() > 128 {
        return Err(TransportError::InvalidHeader);
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TransportError::InvalidHeader);
    }
    Ok(())
}

pub(crate) fn validate_header_value(raw: &str) -> Result<(), TransportError> {
    if raw.is_empty() || raw.len() > MAX_HEADER_VALUE_LEN {
        return Err(TransportError::InvalidHeader);
    }
    // Reject CR, LF, NUL, DEL, and all control chars except horizontal tab.
    if raw
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == 0x7f || (b < 0x20 && b != b'\t'))
    {
        return Err(TransportError::InvalidHeader);
    }
    HeaderValue::from_str(raw).map_err(|_| TransportError::InvalidHeader)?;
    Ok(())
}
