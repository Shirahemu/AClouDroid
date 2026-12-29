//! Fail-closed URL and redirect policy for the future Rust HTTP transport.
//! No network access, credential storage, or raw URL logging is performed here.
#![forbid(unsafe_code)]

use icloud_types::{ErrorCode, Region};
use url::{Host, Url};

const MAX_REDIRECTS: usize = 5;
const TRUSTED_SUFFIXES: &[&str] = &[
    "icloud.com",
    "icloud.com.cn",
    "icloud-content.com",
    "icloud-content.com.cn",
    "apple.com",
    "mzstatic.com",
];

const IDMS_AUTH_HOST: &str = "idmsa.apple.com";
const IDMS_AUTH_EXACT_PATHS: &[&str] = &[
    "/appleauth/auth/signin/init",
    "/appleauth/auth/signin/complete",
    "/appleauth/auth",
    "/appleauth/auth/verify/trusteddevice/securitycode",
    "/appleauth/auth/verify/trusteddevice",
    "/appleauth/auth/verify/phone",
    "/appleauth/auth/verify/phone/securitycode",
    "/appleauth/auth/2sv/trust",
];

/// The caller must explicitly select a credential scope for each new request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestScope {
    /// Account-authenticated iCloud web API, restricted to the explicit account region.
    Session(Region),
    /// Public or signed-transfer URL, never carry account cookies or auth headers.
    CookieFree,
    /// Dedicated Apple IDMS web authentication scope, strictly limited to `idmsa.apple.com`
    /// and the allowlisted `/appleauth/auth*` endpoints. Never carries session cookies and
    /// never survives any redirect.
    Auth,
}

/// Details deliberately omit URLs, query strings and credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    Malformed,
    InsecureScheme,
    UserInfo,
    Fragment,
    Port,
    UntrustedHost,
    WrongRegion,
    DisallowedAuthTarget,
    RedirectLimit,
    DisallowedServiceTarget,
}

impl Violation {
    pub const fn code(self) -> ErrorCode {
        ErrorCode::PolicyViolation
    }
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "Malformed URL",
            Self::InsecureScheme => "HTTPS is required",
            Self::UserInfo => "URL credentials are not permitted",
            Self::Fragment => "URL fragments are not permitted",
            Self::Port => "Non-standard ports are not permitted",
            Self::UntrustedHost => "Untrusted destination",
            Self::WrongRegion => "Destination is outside the account region",
            Self::DisallowedAuthTarget => "Destination is not an allowed authentication endpoint",
            Self::RedirectLimit => "Too many redirects",
            Self::DisallowedServiceTarget => "Service operation not permitted",
        })
    }
}
impl std::error::Error for Violation {}

/// This wrapper is only constructible through policy validation. Debug redacts
/// paths and signed query strings; do not log the URL returned by url().
#[derive(Clone)]
pub struct ValidatedUrl {
    url: Url,
    scope: RequestScope,
    operation: Option<ReadOperation>,
    canonical_root: bool,
}

impl std::fmt::Debug for ValidatedUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedUrl")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl ValidatedUrl {
    pub fn url(&self) -> &Url {
        &self.url
    }
    pub const fn scope(&self) -> RequestScope {
        self.scope
    }
    pub const fn allows_session_headers(&self) -> bool {
        matches!(self.scope, RequestScope::Session(_))
    }

    pub const fn allows_auth_headers(&self) -> bool {
        matches!(self.scope, RequestScope::Auth)
    }

    /// Resolve Location relative to this URL. Don't blindly copy headers:
    /// cross-origin redirects permanently drop the session scope for the chain,
    /// and `RequestScope::Auth` never survives any redirect (even same-origin).
    /// The caller passes the number of redirects already followed (zero initially).
    pub fn redirect(&self, location: &str, followed: usize) -> Result<Self, Violation> {
        if self.operation.is_some() {
            return Err(Violation::DisallowedServiceTarget);
        }
        if followed >= MAX_REDIRECTS {
            return Err(Violation::RedirectLimit);
        }
        if has_ambiguous_chars(location) || location.is_empty() {
            return Err(Violation::Malformed);
        }
        if location.starts_with("//") {
            // Treat network-path references as explicit absolute destinations.
            return self.redirect(&format!("https:{location}"), followed);
        }
        let next = if has_scheme(location) {
            parse_absolute(location)?
        } else {
            self.url.join(location).map_err(|_| Violation::Malformed)?
        };
        // Revalidate even same-origin targets, including fragments and malformed hosts.
        let next = validate_parsed(next, RequestScope::CookieFree)?;
        let scope = match self.scope {
            RequestScope::Auth => RequestScope::CookieFree,
            RequestScope::CookieFree => RequestScope::CookieFree,
            RequestScope::Session(_) if self.url.origin() == next.url.origin() => self.scope,
            RequestScope::Session(_) => RequestScope::CookieFree,
        };
        validate_parsed(next.url, scope)
    }
}

fn has_ambiguous_chars(raw: &str) -> bool {
    raw.chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
}

fn has_scheme(raw: &str) -> bool {
    let prefix = raw.split(['/', '?', '#']).next().unwrap_or("");
    prefix.contains(':')
}

fn parse_absolute(raw: &str) -> Result<Url, Violation> {
    if raw.is_empty() || has_ambiguous_chars(raw) {
        return Err(Violation::Malformed);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Violation::Malformed)?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(Violation::InsecureScheme);
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(Violation::Malformed)?;
    if authority.is_empty() {
        return Err(Violation::Malformed);
    }
    // URL parsers may normalize away empty userinfo, encoded host octets or trailing dots.
    // Reject these spellings before parsing rather than relying on normalization.
    if authority.contains('@') {
        return Err(Violation::UserInfo);
    }
    if authority.contains('%') || !authority.is_ascii() {
        return Err(Violation::Malformed);
    }
    Url::parse(raw).map_err(|_| Violation::Malformed)
}

fn matches_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn valid_dns_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn validate_parsed(url: Url, scope: RequestScope) -> Result<ValidatedUrl, Violation> {
    if url.scheme() != "https" {
        return Err(Violation::InsecureScheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Violation::UserInfo);
    }
    if url.fragment().is_some() {
        return Err(Violation::Fragment);
    }
    if url.port_or_known_default() != Some(443) {
        return Err(Violation::Port);
    }
    let Some(Host::Domain(host)) = url.host() else {
        return Err(Violation::UntrustedHost);
    };
    if !valid_dns_name(host) || !TRUSTED_SUFFIXES.iter().any(|s| matches_suffix(host, s)) {
        return Err(Violation::UntrustedHost);
    }
    match scope {
        RequestScope::Session(region) => {
            let suffix = match region {
                Region::Global => "icloud.com",
                Region::MainlandChina => "icloud.com.cn",
            };
            if !matches_suffix(host, suffix) {
                return Err(Violation::WrongRegion);
            }
        }
        RequestScope::Auth => {
            if host != IDMS_AUTH_HOST {
                return Err(Violation::DisallowedAuthTarget);
            }
            let path = url.path();
            if !IDMS_AUTH_EXACT_PATHS.contains(&path) {
                return Err(Violation::DisallowedAuthTarget);
            }
            match (path, url.query()) {
                ("/appleauth/auth/signin/complete", Some("isRememberMeEnabled=true")) => {}
                (_, None) if path != "/appleauth/auth/signin/complete" => {}
                _ => return Err(Violation::DisallowedAuthTarget),
            }
        }
        RequestScope::CookieFree => {}
    }
    Ok(ValidatedUrl {
        url,
        scope,
        operation: None,
        canonical_root: false,
    })
}

/// Accept only explicitly allowed HTTPS destinations. No production test-host bypass.
pub fn validate(raw: &str, scope: RequestScope) -> Result<ValidatedUrl, Violation> {
    let mut parsed = validate_parsed(parse_absolute(raw)?, scope)?;
    if let Some((_, rest)) = raw.split_once("://") {
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        parsed.canonical_root = matches!(&rest[authority_end..], "" | "/");
    }
    Ok(parsed)
}

mod service;
pub use service::{ReadMethod, ReadOperation, ServiceId, service_read_url};

impl ValidatedUrl {
    /// Immutable marker consumed by the transport method/redirect checks.
    pub const fn read_operation(&self) -> Option<ReadOperation> {
        self.operation
    }
}
