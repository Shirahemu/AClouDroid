//! Narrowly scoped Apple IDMS web authentication request and response boundary.
//!
//! This module isolates `idmsa.apple.com` web SRP / 2FA traffic from both
//! [`icloud_policy::RequestScope::Session`] and [`icloud_policy::RequestScope::CookieFree`]:
//! - Only the exact allowlisted `(method, path, query)` pairs documented in the legacy Go
//!   reference (`go-core/web_auth.go`) can be constructed.
//! - Only allowlisted IDMS protocol headers are emitted; session cookies and arbitrary
//!   caller headers cannot be attached.
//! - Sensitive flow headers (`scnt`, `x-apple-id-session-id`, `x-apple-session-token`,
//!   `x-apple-twosv-trust-token`) are wrapped in [`SecretValue`], redacted in `Debug`,
//!   zeroized on drop, and marked sensitive on the wire.
//! - Redirects are unconditionally rejected by [`crate::Transport::send_auth`].

use std::fmt;

use http::{HeaderMap, HeaderName, HeaderValue};
use icloud_policy::{RequestScope, ValidatedUrl, validate};
use icloud_types::Region;

use crate::cancel::CancellationToken;
use crate::error::TransportError;
use crate::headers::{SecretValue, validate_header_value};
use crate::request::{RequestBody, ResponseEncodingPolicy};

/// Public Apple iCloud web widget / first-party OAuth client key used by `icloud.com` and
/// `icloud.com.cn` (`go-core/web_auth.go`).
pub const ICLOUD_WEB_WIDGET_KEY: &str =
    "d39ba9916b7251055b22c7f910e2ea796ee65e98b2ddecea8f5dde8d9d1a815d";

const IDMSA_ORIGIN: &str = "https://idmsa.apple.com";
const IDMSA_REFERER: &str = "https://idmsa.apple.com/";
const MAX_FRAME_ID_LEN: usize = 128;

/// HTTP methods permitted strictly within the IDMS authentication boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthMethod {
    Get,
    Post,
    Put,
}

impl AuthMethod {
    pub(crate) const fn to_http(self) -> http::Method {
        match self {
            Self::Get => http::Method::GET,
            Self::Post => http::Method::POST,
            Self::Put => http::Method::PUT,
        }
    }

    pub(crate) const fn allows_body(self) -> bool {
        matches!(self, Self::Post | Self::Put)
    }
}

/// Exact allowlisted IDMS web authentication endpoints from `go-core/web_auth.go`.
///
/// Each variant fixes both the destination URL and the sole permitted HTTP method.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthEndpoint {
    /// `POST /appleauth/auth/signin/init`
    SignInInit,
    /// `POST /appleauth/auth/signin/complete?isRememberMeEnabled=true`
    SignInComplete,
    /// `GET /appleauth/auth`
    AuthOptions,
    /// `PUT /appleauth/auth/verify/trusteddevice/securitycode`
    TriggerTrustedDevicePush,
    /// `GET /appleauth/auth/verify/trusteddevice`
    TriggerTrustedDevicePushFallback,
    /// `PUT /appleauth/auth/verify/phone`
    RequestSmsCode,
    /// `POST /appleauth/auth/verify/phone/securitycode`
    VerifySmsCode,
    /// `POST /appleauth/auth/verify/trusteddevice/securitycode`
    VerifyTrustedDeviceCode,
    /// `GET /appleauth/auth/2sv/trust`
    TrustBrowser,
}

impl AuthEndpoint {
    /// Returns the sole permitted HTTP method for this endpoint.
    pub const fn method(self) -> AuthMethod {
        match self {
            Self::SignInInit
            | Self::SignInComplete
            | Self::VerifySmsCode
            | Self::VerifyTrustedDeviceCode => AuthMethod::Post,
            Self::TriggerTrustedDevicePush | Self::RequestSmsCode => AuthMethod::Put,
            Self::AuthOptions | Self::TriggerTrustedDevicePushFallback | Self::TrustBrowser => {
                AuthMethod::Get
            }
        }
    }

    /// Returns the exact allowlisted HTTPS URL on `idmsa.apple.com`.
    pub const fn url(self) -> &'static str {
        match self {
            Self::SignInInit => "https://idmsa.apple.com/appleauth/auth/signin/init",
            Self::SignInComplete => {
                "https://idmsa.apple.com/appleauth/auth/signin/complete?isRememberMeEnabled=true"
            }
            Self::AuthOptions => "https://idmsa.apple.com/appleauth/auth",
            Self::TriggerTrustedDevicePush => {
                "https://idmsa.apple.com/appleauth/auth/verify/trusteddevice/securitycode"
            }
            Self::TriggerTrustedDevicePushFallback => {
                "https://idmsa.apple.com/appleauth/auth/verify/trusteddevice"
            }
            Self::RequestSmsCode => "https://idmsa.apple.com/appleauth/auth/verify/phone",
            Self::VerifySmsCode => {
                "https://idmsa.apple.com/appleauth/auth/verify/phone/securitycode"
            }
            Self::VerifyTrustedDeviceCode => {
                "https://idmsa.apple.com/appleauth/auth/verify/trusteddevice/securitycode"
            }
            Self::TrustBrowser => "https://idmsa.apple.com/appleauth/auth/2sv/trust",
        }
    }
}

/// Sensitive per-flow IDMS request headers (`scnt` and `X-Apple-ID-Session-Id`).
///
/// Deliberately non-`Clone` and redacted in `Debug`.
#[derive(Default)]
pub struct AuthSessionHeaders {
    scnt: Option<SecretValue>,
    apple_id_session_id: Option<SecretValue>,
}

impl AuthSessionHeaders {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_scnt(mut self, scnt: SecretValue) -> Self {
        self.scnt = Some(scnt);
        self
    }

    pub fn with_apple_id_session_id(mut self, session_id: SecretValue) -> Self {
        self.apple_id_session_id = Some(session_id);
        self
    }

    pub(crate) fn scnt(&self) -> Option<&SecretValue> {
        self.scnt.as_ref()
    }

    pub(crate) fn apple_id_session_id(&self) -> Option<&SecretValue> {
        self.apple_id_session_id.as_ref()
    }
}

impl fmt::Debug for AuthSessionHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSessionHeaders")
            .field("has_scnt", &self.scnt.is_some())
            .field(
                "has_apple_id_session_id",
                &self.apple_id_session_id.is_some(),
            )
            .finish()
    }
}

/// Redacted IDMS authentication response headers extracted only in [`RequestScope::Auth`].
pub struct AuthResponseHeaders {
    scnt: Option<SecretValue>,
    apple_id_session_id: Option<SecretValue>,
    apple_session_token: Option<SecretValue>,
    apple_twosv_trust_token: Option<SecretValue>,
    has_hashcash_challenge: bool,
}

impl AuthResponseHeaders {
    pub(crate) fn from_http(headers: &HeaderMap) -> Self {
        let extract = |name: &str| -> Option<SecretValue> {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| SecretValue::new(s).ok())
        };

        let has_hashcash_challenge = headers
            .get("x-apple-hc-bits")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| !s.trim().is_empty())
            || headers
                .get("x-apple-hc-challenge")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| !s.trim().is_empty());

        Self {
            scnt: extract("scnt"),
            apple_id_session_id: extract("x-apple-id-session-id"),
            apple_session_token: extract("x-apple-session-token"),
            apple_twosv_trust_token: extract("x-apple-twosv-trust-token"),
            has_hashcash_challenge,
        }
    }

    pub fn scnt(&self) -> Option<&SecretValue> {
        self.scnt.as_ref()
    }

    pub fn apple_id_session_id(&self) -> Option<&SecretValue> {
        self.apple_id_session_id.as_ref()
    }

    pub fn apple_session_token(&self) -> Option<&SecretValue> {
        self.apple_session_token.as_ref()
    }

    pub fn apple_twosv_trust_token(&self) -> Option<&SecretValue> {
        self.apple_twosv_trust_token.as_ref()
    }

    /// Returns `true` when Apple returned `X-Apple-HC-Bits` or `X-Apple-HC-Challenge`.
    /// Callers must fail closed with `WEB_AUTH_REQUIRED` and never attempt to solve it.
    pub const fn has_hashcash_challenge(&self) -> bool {
        self.has_hashcash_challenge
    }
}

impl fmt::Debug for AuthResponseHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthResponseHeaders")
            .field("has_scnt", &self.scnt.is_some())
            .field(
                "has_apple_id_session_id",
                &self.apple_id_session_id.is_some(),
            )
            .field(
                "has_apple_session_token",
                &self.apple_session_token.is_some(),
            )
            .field(
                "has_apple_twosv_trust_token",
                &self.apple_twosv_trust_token.is_some(),
            )
            .field("has_hashcash_challenge", &self.has_hashcash_challenge)
            .finish()
    }
}

/// Validated outbound request strictly scoped to an allowlisted IDMS authentication endpoint.
pub struct AuthRequest {
    pub(crate) endpoint: AuthEndpoint,
    pub(crate) url: ValidatedUrl,
    pub(crate) region: Region,
    pub(crate) frame_id: String,
    pub(crate) user_agent: Option<String>,
    pub(crate) session_headers: AuthSessionHeaders,
    pub(crate) body: RequestBody,
    pub(crate) max_response_bytes: Option<u64>,
    pub(crate) encoding_policy: ResponseEncodingPolicy,
    pub(crate) cancel: CancellationToken,
}

impl AuthRequest {
    /// Starts building an IDMS authentication request for an allowlisted [`AuthEndpoint`].
    pub fn builder(
        endpoint: AuthEndpoint,
        region: Region,
        frame_id: impl Into<String>,
    ) -> AuthRequestBuilder {
        AuthRequestBuilder {
            endpoint,
            region,
            frame_id: frame_id.into(),
            user_agent: None,
            session_headers: AuthSessionHeaders::new(),
            body: RequestBody::Empty,
            max_response_bytes: None,
            encoding_policy: ResponseEncodingPolicy::AllowGzip,
            cancel: CancellationToken::new(),
        }
    }

    pub const fn endpoint(&self) -> AuthEndpoint {
        self.endpoint
    }

    pub const fn method(&self) -> AuthMethod {
        self.endpoint.method()
    }

    pub fn url(&self) -> &ValidatedUrl {
        &self.url
    }

    pub const fn region(&self) -> Region {
        self.region
    }

    pub fn body(&self) -> &RequestBody {
        &self.body
    }

    pub fn session_headers(&self) -> &AuthSessionHeaders {
        &self.session_headers
    }

    pub(crate) fn write_allowlisted_headers(
        &self,
        headers: &mut HeaderMap,
    ) -> Result<(), TransportError> {
        headers.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );
        if let Some(ua) = self.user_agent.as_deref() {
            let hv = HeaderValue::from_str(ua).map_err(|_| TransportError::InvalidHeader)?;
            headers.insert(http::header::USER_AGENT, hv);
        }
        headers.insert(http::header::ORIGIN, HeaderValue::from_static(IDMSA_ORIGIN));
        headers.insert(
            http::header::REFERER,
            HeaderValue::from_static(IDMSA_REFERER),
        );
        headers.insert(
            HeaderName::from_static("x-apple-widget-key"),
            HeaderValue::from_static(ICLOUD_WEB_WIDGET_KEY),
        );
        headers.insert(
            HeaderName::from_static("x-apple-oauth-client-id"),
            HeaderValue::from_static(ICLOUD_WEB_WIDGET_KEY),
        );
        headers.insert(
            HeaderName::from_static("x-apple-oauth-client-type"),
            HeaderValue::from_static("firstPartyAuth"),
        );
        let redirect_uri = match self.region {
            Region::Global => "https://www.icloud.com",
            Region::MainlandChina => "https://www.icloud.com.cn",
        };
        headers.insert(
            HeaderName::from_static("x-apple-oauth-redirect-uri"),
            HeaderValue::from_static(redirect_uri),
        );
        headers.insert(
            HeaderName::from_static("x-apple-oauth-require-grant-code"),
            HeaderValue::from_static("true"),
        );
        headers.insert(
            HeaderName::from_static("x-apple-oauth-response-mode"),
            HeaderValue::from_static("web_message"),
        );
        headers.insert(
            HeaderName::from_static("x-apple-oauth-response-type"),
            HeaderValue::from_static("code"),
        );
        let frame_hv =
            HeaderValue::from_str(&self.frame_id).map_err(|_| TransportError::InvalidHeader)?;
        headers.insert(HeaderName::from_static("x-apple-frame-id"), frame_hv);
        headers.insert(
            HeaderName::from_static("x-requested-with"),
            HeaderValue::from_static("XMLHttpRequest"),
        );

        if let Some(scnt) = self.session_headers.scnt() {
            headers.insert(
                HeaderName::from_static("scnt"),
                scnt.to_sensitive_header_value()?,
            );
        }
        if let Some(sid) = self.session_headers.apple_id_session_id() {
            headers.insert(
                HeaderName::from_static("x-apple-id-session-id"),
                sid.to_sensitive_header_value()?,
            );
        }
        Ok(())
    }
}

impl fmt::Debug for AuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRequest")
            .field("endpoint", &self.endpoint)
            .field("url", &self.url)
            .field("region", &self.region)
            .field("session_headers", &self.session_headers)
            .field("body", &self.body)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("encoding_policy", &self.encoding_policy)
            .field("cancel", &self.cancel)
            .finish()
    }
}

/// Builder for [`AuthRequest`].
pub struct AuthRequestBuilder {
    endpoint: AuthEndpoint,
    region: Region,
    frame_id: String,
    user_agent: Option<String>,
    session_headers: AuthSessionHeaders,
    body: RequestBody,
    max_response_bytes: Option<u64>,
    encoding_policy: ResponseEncodingPolicy,
    cancel: CancellationToken,
}

impl AuthRequestBuilder {
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Result<Self, TransportError> {
        let ua = user_agent.into();
        validate_header_value(&ua)?;
        self.user_agent = Some(ua);
        Ok(self)
    }

    pub fn session_headers(mut self, session_headers: AuthSessionHeaders) -> Self {
        self.session_headers = session_headers;
        self
    }

    pub fn body(mut self, body: RequestBody) -> Self {
        self.body = body;
        self
    }

    pub fn max_response_bytes(mut self, max_bytes: u64) -> Result<Self, TransportError> {
        if max_bytes == 0 {
            return Err(TransportError::InvalidRequest);
        }
        self.max_response_bytes = Some(max_bytes);
        Ok(self)
    }

    pub fn encoding_policy(mut self, policy: ResponseEncodingPolicy) -> Self {
        self.encoding_policy = policy;
        self
    }

    pub fn cancellation(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    pub fn build(self) -> Result<AuthRequest, TransportError> {
        if self.frame_id.is_empty()
            || self.frame_id.len() > MAX_FRAME_ID_LEN
            || !self
                .frame_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(TransportError::InvalidHeader);
        }
        if !self.endpoint.method().allows_body() && !self.body.is_empty() {
            return Err(TransportError::InvalidRequest);
        }
        let url = validate(self.endpoint.url(), RequestScope::Auth)?;
        Ok(AuthRequest {
            endpoint: self.endpoint,
            url,
            region: self.region,
            frame_id: self.frame_id,
            user_agent: self.user_agent,
            session_headers: self.session_headers,
            body: self.body,
            max_response_bytes: self.max_response_bytes,
            encoding_policy: self.encoding_policy,
            cancel: self.cancel,
        })
    }
}
