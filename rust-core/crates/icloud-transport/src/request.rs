//! Explicit request types and fail-closed request builder.

use std::fmt;

use bytes::Bytes;
use icloud_policy::{RequestScope, ValidatedUrl};

use crate::cancel::CancellationToken;
use crate::error::TransportError;
use crate::headers::{SafeHeaderName, SafeHeaders, SessionCredentials};

/// Supported HTTP methods for the initial transport contract.
///
/// Upload / mutating methods outside this set (such as `PUT`, `PATCH`, `DELETE`) are
/// intentionally omitted until an upload contract is designed and verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Get,
    Head,
    Post,
}

impl Method {
    pub(crate) const fn to_http(self) -> http::Method {
        match self {
            Self::Get => http::Method::GET,
            Self::Head => http::Method::HEAD,
            Self::Post => http::Method::POST,
        }
    }

    pub(crate) fn matches_read_operation(self, url: &ValidatedUrl) -> bool {
        use icloud_policy::ReadMethod;
        match url.read_operation().map(|op| op.method()) {
            None => true,
            Some(ReadMethod::Get) => self == Self::Get,
            Some(ReadMethod::Post) => self == Self::Post,
        }
    }

    pub(crate) const fn allows_body(self) -> bool {
        matches!(self, Self::Post)
    }
}

/// Controls the `Accept-Encoding` header and accepted response content encodings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ResponseEncodingPolicy {
    /// Advertise `gzip, identity` (suitable for JSON/metadata API calls).
    #[default]
    AllowGzip,
    /// Advertise `identity` only and reject compressed responses (suitable for
    /// already-compressed media downloads or byte-range transfers).
    IdentityOnly,
}

/// Bounded request payload.
///
/// `Debug` redacts payload contents to prevent leaking private request fields or tokens.
#[derive(Clone, Eq, PartialEq)]
pub enum RequestBody {
    Empty,
    Json(Bytes),
}

impl RequestBody {
    /// Creates an empty body.
    pub const fn empty() -> Self {
        Self::Empty
    }

    /// Creates a JSON body (`Content-Type: application/json`).
    pub fn json(bytes: impl Into<Bytes>) -> Self {
        Self::Json(bytes.into())
    }

    /// Returns the payload length in bytes.
    pub fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Json(b) => b.len(),
        }
    }

    /// Returns `true` if the body is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) const fn content_type(&self) -> Option<&'static str> {
        match self {
            Self::Empty => None,
            Self::Json(_) => Some("application/json"),
        }
    }

    pub(crate) fn as_bytes(&self) -> Bytes {
        match self {
            Self::Empty => Bytes::new(),
            Self::Json(b) => b.clone(),
        }
    }
}

impl fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("RequestBody::Empty"),
            Self::Json(b) => f
                .debug_struct("RequestBody::Json")
                .field("len", &b.len())
                .finish_non_exhaustive(),
        }
    }
}

/// Validated outbound HTTP request.
///
/// Consumes [`ValidatedUrl`] and optional [`SessionCredentials`] so credentials are never
/// stored in the transport and are dropped once the request completes.
pub struct Request {
    pub(crate) method: Method,
    pub(crate) url: ValidatedUrl,
    pub(crate) headers: SafeHeaders,
    pub(crate) credentials: Option<SessionCredentials>,
    pub(crate) body: RequestBody,
    pub(crate) max_response_bytes: Option<u64>,
    pub(crate) encoding_policy: ResponseEncodingPolicy,
    pub(crate) cancel: CancellationToken,
}

impl Request {
    /// Starts building a request for a policy-validated destination.
    pub fn builder(method: Method, url: ValidatedUrl) -> RequestBuilder {
        RequestBuilder {
            method,
            url,
            headers: SafeHeaders::new(),
            credentials: None,
            body: RequestBody::Empty,
            max_response_bytes: None,
            encoding_policy: ResponseEncodingPolicy::AllowGzip,
            cancel: CancellationToken::new(),
        }
    }

    /// Convenience constructor for a `GET` request without credentials.
    pub fn get(url: ValidatedUrl) -> RequestBuilder {
        Self::builder(Method::Get, url)
    }

    /// Convenience constructor for a `HEAD` request without credentials.
    pub fn head(url: ValidatedUrl) -> RequestBuilder {
        Self::builder(Method::Head, url)
    }

    /// Convenience constructor for a `POST` request.
    pub fn post(url: ValidatedUrl) -> RequestBuilder {
        Self::builder(Method::Post, url)
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn url(&self) -> &ValidatedUrl {
        &self.url
    }

    /// Bounded payload inspection for trusted synthetic executors. Never log it.
    pub fn body(&self) -> &RequestBody {
        &self.body
    }

    pub fn max_response_bytes(&self) -> Option<u64> {
        self.max_response_bytes
    }

    pub fn headers(&self) -> &SafeHeaders {
        &self.headers
    }

    pub fn has_credentials(&self) -> bool {
        self.credentials.is_some()
    }

    pub const fn encoding_policy(&self) -> ResponseEncodingPolicy {
        self.encoding_policy
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &self.headers)
            .field("has_credentials", &self.credentials.is_some())
            .field("body", &self.body)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("encoding_policy", &self.encoding_policy)
            .field("cancel", &self.cancel)
            .finish()
    }
}

/// Service metadata permits only a regional session cookie and canonical Origin/Referer.
pub(crate) fn enforce_service_credentials(
    url: &ValidatedUrl,
    credentials: Option<&SessionCredentials>,
) -> Result<(), TransportError> {
    if url.read_operation().is_none() {
        return Ok(());
    }
    let Some(creds) = credentials else {
        return Err(TransportError::InvalidRequest);
    };
    if creds.cookie().is_none() {
        return Err(TransportError::InvalidRequest);
    }
    if creds.authorization().is_some() || !creds.apple_headers().is_empty() {
        return Err(TransportError::CredentialsNotAllowedInScope);
    }
    Ok(())
}

/// Builder for [`Request`] enforcing method/body and scope/credential invariants before send.
pub struct RequestBuilder {
    method: Method,
    url: ValidatedUrl,
    headers: SafeHeaders,
    credentials: Option<SessionCredentials>,
    body: RequestBody,
    max_response_bytes: Option<u64>,
    encoding_policy: ResponseEncodingPolicy,
    cancel: CancellationToken,
}

impl RequestBuilder {
    /// Inserts a validated safe header.
    pub fn header(
        mut self,
        name: SafeHeaderName,
        value: impl Into<String>,
    ) -> Result<Self, TransportError> {
        self.headers.insert(name, value)?;
        Ok(self)
    }

    /// Inserts a header only if the raw name is on the public safe allowlist.
    pub fn checked_header(
        mut self,
        raw_name: &str,
        value: impl Into<String>,
    ) -> Result<Self, TransportError> {
        self.headers.insert_checked(raw_name, value)?;
        Ok(self)
    }

    /// Replaces the safe headers collection.
    pub fn headers(mut self, headers: SafeHeaders) -> Self {
        self.headers = headers;
        self
    }

    /// Attaches session credentials. Rejected by [`Self::build`] if the URL scope is `CookieFree`.
    pub fn credentials(mut self, credentials: SessionCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Sets the request body. Rejected by [`Self::build`] for `GET` and `HEAD`.
    pub fn body(mut self, body: RequestBody) -> Self {
        self.body = body;
        self
    }

    /// Sets a per-request maximum response size (in bytes, including after decompression).
    ///
    /// Must be non-zero. The transport always caps this value against the applicable
    /// success or error ceiling in [`crate::BodyLimits`].
    pub fn max_response_bytes(mut self, max_bytes: u64) -> Result<Self, TransportError> {
        if max_bytes == 0 {
            return Err(TransportError::InvalidRequest);
        }
        self.max_response_bytes = Some(max_bytes);
        Ok(self)
    }

    /// Selects the response content-encoding policy.
    pub fn encoding_policy(mut self, policy: ResponseEncodingPolicy) -> Self {
        self.encoding_policy = policy;
        self
    }

    /// Convenience helper requesting `Accept-Encoding: identity` (appropriate for media).
    pub fn identity_only(mut self) -> Self {
        self.encoding_policy = ResponseEncodingPolicy::IdentityOnly;
        self
    }

    /// Attaches a cooperative cancellation token for the request and its response stream.
    pub fn cancellation(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// Validates all request invariants and builds the [`Request`].
    pub fn build(self) -> Result<Request, TransportError> {
        enforce_service_credentials(&self.url, self.credentials.as_ref())?;
        if !self.method.matches_read_operation(&self.url) {
            return Err(TransportError::InvalidRequest);
        }
        if matches!(self.url.scope(), RequestScope::Auth) {
            return Err(TransportError::AuthScopeRequiresAuthRequest);
        }
        if matches!(self.url.scope(), RequestScope::CookieFree) && self.credentials.is_some() {
            return Err(TransportError::CredentialsNotAllowedInScope);
        }
        if !self.method.allows_body() && !self.body.is_empty() {
            return Err(TransportError::InvalidRequest);
        }
        Ok(Request {
            method: self.method,
            url: self.url,
            headers: self.headers,
            credentials: self.credentials,
            body: self.body,
            max_response_bytes: self.max_response_bytes,
            encoding_policy: self.encoding_policy,
            cancel: self.cancel,
        })
    }
}
