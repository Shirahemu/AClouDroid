//! Explicit owned credential provider boundary for `icloud-photos`.
//!
//! No global mutable session, no raw cookie disk persistence, no long-lived cookie
//! copies in the transport adapter, and no dependency on unmerged Session/Auth crates.
//!
//! The future `Account + generation` integration adapter is deferred; callers inject
//! any [`CredentialProvider`] implementation. [`SessionCookieSet`] is a temporary,
//! bounded in-memory provider that restricts cookie names to the exact evidence-backed
//! Photos subset (`X-APPLE-WEBAUTH-TOKEN`, `X-APPLE-WEBAUTH-HSA-TRUST`,
//! `X-APPLE-WEBAUTH-PCS-CloudKit`, and optional `X-APPLE-WEBAUTH-PCS-Photos`),
//! rejects case-insensitive duplicates, requires the three core CloudKit Photos cookies,
//! and zeroizes values on replacement and drop.

use std::collections::BTreeMap;
use std::fmt;

use icloud_transport::{SecretValue, SessionCredentials};
use icloud_types::Region;
use zeroize::Zeroize;

use crate::error::PhotosError;

/// Required and optional cookie names for iCloud Photos web CloudKit sessions
/// (case-insensitive matching per `docs/PITFALLS.md` §6 and `CONTRACT.md` §1.2).
pub const REQUIRED_TOKEN_COOKIE: &str = "X-APPLE-WEBAUTH-TOKEN";
pub const REQUIRED_TRUST_COOKIE: &str = "X-APPLE-WEBAUTH-HSA-TRUST";
pub const REQUIRED_CLOUDKIT_PCS_COOKIE: &str = "X-APPLE-WEBAUTH-PCS-CloudKit";
pub const OPTIONAL_PHOTOS_PCS_COOKIE: &str = "X-APPLE-WEBAUTH-PCS-Photos";

const ALLOWED_PHOTOS_COOKIES: &[&str] = &[
    REQUIRED_TOKEN_COOKIE,
    REQUIRED_TRUST_COOKIE,
    REQUIRED_CLOUDKIT_PCS_COOKIE,
    OPTIONAL_PHOTOS_PCS_COOKIE,
];
const MAX_COOKIE_COUNT: usize = ALLOWED_PHOTOS_COOKIES.len();
const MAX_COOKIE_NAME_LEN: usize = 128;
const MAX_COOKIE_VALUE_LEN: usize = 4096;

/// Boundary trait supplying per-request session credentials for `Session(Region)` API calls.
///
/// Implementations must never return credentials for a different region than requested,
/// must never attach credentials to `CookieFree` requests, and must not copy credentials
/// into long-lived transport state.
pub trait CredentialProvider: Send + Sync {
    fn session_credentials(&self, region: Region) -> Result<SessionCredentials, PhotosError>;
}

/// Owned string wrapper that always zeroizes its buffer on drop (including on map replacement).
struct ZeroizingString(String);

impl ZeroizingString {
    fn new(value: String) -> Self {
        Self(value)
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Temporary, bounded in-memory cookie provider for constructing deterministic `Cookie` headers.
///
/// - Restricts accepted cookie names to the exact evidence-backed Photos subset
///   (`X-APPLE-WEBAUTH-TOKEN`, `X-APPLE-WEBAUTH-HSA-TRUST`, `X-APPLE-WEBAUTH-PCS-CloudKit`,
///   and optional `X-APPLE-WEBAUTH-PCS-Photos`), matched case-insensitively.
/// - Rejects control characters, whitespace, `;`, `=`, empty names/values, and
///   case-insensitive duplicate cookie names in [`Self::parse_header`].
/// - Strips surrounding double quotes (`"..."`) and skips RFC 2965 `$`-prefixed attributes.
/// - Requires all three core CloudKit Photos cookies before issuing [`SessionCredentials`].
/// - Zeroizes cookie values immediately on replacement and on drop; redacts values in `Debug`.
pub struct SessionCookieSet {
    region: Region,
    cookies: BTreeMap<String, ZeroizingString>,
}

impl SessionCookieSet {
    /// Creates an empty cookie set bound to an explicit [`Region`].
    pub fn new(region: Region) -> Self {
        Self {
            region,
            cookies: BTreeMap::new(),
        }
    }

    /// Parses a semicolon-separated cookie header string into a normalized [`SessionCookieSet`].
    ///
    /// Rejects non-`X-APPLE-WEBAUTH-*` cookies, case-insensitive duplicate cookie names,
    /// control characters, excessive counts/lengths, and empty cookie sets.
    pub fn parse_header(region: Region, raw_cookie_header: &str) -> Result<Self, PhotosError> {
        let mut set = Self::new(region);
        for part in raw_cookie_header.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((raw_name, raw_val)) = trimmed.split_once('=') else {
                return Err(PhotosError::InvalidInput("malformed cookie attribute"));
            };
            let name = raw_name.trim();
            if name.is_empty() {
                return Err(PhotosError::InvalidInput("empty cookie name"));
            }
            if name.starts_with('$') {
                // Skip RFC 2965 $Path / $Version attributes.
                continue;
            }
            if set.contains_case_insensitive(name) {
                return Err(PhotosError::InvalidInput("duplicate cookie name"));
            }
            let val = strip_surrounding_quotes(raw_val.trim());
            set.insert(name, val)?;
        }
        if set.cookies.is_empty() {
            return Err(PhotosError::InvalidInput(
                "cookie header contains no cookies",
            ));
        }
        Ok(set)
    }

    /// Inserts or replaces a single `X-APPLE-WEBAUTH-*` cookie after strict validation.
    ///
    /// Any previously stored value for the same cookie (matched case-insensitively) is
    /// removed and zeroized immediately on drop.
    pub fn insert(&mut self, name: &str, value: &str) -> Result<(), PhotosError> {
        let name = name.trim();
        validate_cookie_name(name)?;
        let cleaned = strip_surrounding_quotes(value.trim());
        validate_cookie_value(cleaned)?;

        let existing_key = self
            .cookies
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .cloned();

        if let Some(old_key) = existing_key {
            // Removing drops and zeroizes the previous ZeroizingString immediately.
            let _ = self.cookies.remove(&old_key);
        } else if self.cookies.len() >= MAX_COOKIE_COUNT {
            return Err(PhotosError::InvalidInput("too many session cookies"));
        }

        self.cookies
            .insert(name.to_owned(), ZeroizingString::new(cleaned.to_owned()));
        Ok(())
    }

    fn contains_case_insensitive(&self, name: &str) -> bool {
        self.cookies.keys().any(|k| k.eq_ignore_ascii_case(name))
    }

    /// Returns `true` when all three core CloudKit Photos cookies are present
    /// (with case-insensitive matching for `X-APPLE-WEBAUTH-PCS-CloudKit`).
    pub fn has_required_cloudkit_cookies(&self) -> bool {
        let has_token = self.contains_case_insensitive(REQUIRED_TOKEN_COOKIE);
        let has_trust = self.contains_case_insensitive(REQUIRED_TRUST_COOKIE);
        let has_pcs = self.contains_case_insensitive(REQUIRED_CLOUDKIT_PCS_COOKIE);
        has_token && has_trust && has_pcs
    }

    /// Builds a deterministic, key-sorted `Cookie` header wrapped in [`SecretValue`].
    pub fn build_cookie_header(&self) -> Result<SecretValue, PhotosError> {
        if !self.has_required_cloudkit_cookies() {
            return Err(PhotosError::InvalidInput(
                "missing required CloudKit session cookies",
            ));
        }
        let mut out = String::new();
        for (idx, (k, v)) in self.cookies.iter().enumerate() {
            if idx > 0 {
                out.push_str("; ");
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v.as_str());
        }
        let res = SecretValue::new(out);
        res.map_err(PhotosError::from)
    }

    pub const fn region(&self) -> Region {
        self.region
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }
}

impl CredentialProvider for SessionCookieSet {
    fn session_credentials(&self, region: Region) -> Result<SessionCredentials, PhotosError> {
        if region != self.region {
            return Err(PhotosError::Policy(icloud_policy::Violation::WrongRegion));
        }
        let cookie_secret = self.build_cookie_header()?;
        Ok(SessionCredentials::new()
            .with_cookie(cookie_secret)
            .with_region_origin(true))
    }
}

impl Drop for SessionCookieSet {
    fn drop(&mut self) {
        self.cookies.clear();
    }
}

impl fmt::Debug for SessionCookieSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.cookies.keys().map(String::as_str).collect();
        f.debug_struct("SessionCookieSet")
            .field("region", &self.region)
            .field("cookie_names", &names)
            .finish()
    }
}

fn validate_cookie_name(name: &str) -> Result<(), PhotosError> {
    if name.is_empty() || name.len() > MAX_COOKIE_NAME_LEN || name.starts_with('$') {
        return Err(PhotosError::InvalidInput("invalid cookie name"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PhotosError::InvalidInput(
            "invalid character in cookie name",
        ));
    }
    if !ALLOWED_PHOTOS_COOKIES
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(name))
    {
        return Err(PhotosError::InvalidInput(
            "cookie name outside Photos session cookie allowlist",
        ));
    }
    Ok(())
}

fn validate_cookie_value(cleaned: &str) -> Result<(), PhotosError> {
    if cleaned.is_empty() || cleaned.len() > MAX_COOKIE_VALUE_LEN {
        return Err(PhotosError::InvalidInput("invalid cookie value length"));
    }
    if cleaned.bytes().any(|b| {
        b == b'\r' || b == b'\n' || b == 0 || b == 0x7f || b == b';' || b < 0x20 || b == b' '
    }) {
        return Err(PhotosError::InvalidInput(
            "invalid control or separator character in cookie value",
        ));
    }
    Ok(())
}

fn strip_surrounding_quotes(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw)
}
