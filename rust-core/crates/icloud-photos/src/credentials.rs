//! Explicit owned credential provider boundary for `icloud-photos`.
//!
//! No global mutable session, no raw cookie disk persistence, and no dependency on
//! unmerged session/auth crates. Future session crates implement [`CredentialProvider`]
//! to supply per-request [`SessionCredentials`] scoped to the explicit [`Region`].

use std::collections::BTreeMap;
use std::fmt;

use icloud_transport::{SecretValue, SessionCredentials};
use icloud_types::Region;
use zeroize::Zeroize;

use crate::error::PhotosError;

/// Required cookie names for iCloud Photos web CloudKit sessions (case-insensitive check
/// for `X-APPLE-WEBAUTH-PCS-CloudKit` per `docs/PITFALLS.md` §6).
pub const REQUIRED_TOKEN_COOKIE: &str = "X-APPLE-WEBAUTH-TOKEN";
pub const REQUIRED_TRUST_COOKIE: &str = "X-APPLE-WEBAUTH-HSA-TRUST";
pub const REQUIRED_CLOUDKIT_PCS_COOKIE: &str = "X-APPLE-WEBAUTH-PCS-CloudKit";

/// Boundary trait supplying per-request session credentials for `Session(Region)` API calls.
///
/// Implementations must never return credentials for a different region than requested
/// and must never attach credentials to `CookieFree` requests.
pub trait CredentialProvider: Send + Sync {
    fn session_credentials(&self, region: Region) -> Result<SessionCredentials, PhotosError>;
}

/// Owned, zeroized cookie map for constructing deterministic `Cookie` headers.
///
/// - Strips surrounding double quotes (`"..."`) from cookie values (`CONTRACT.md` §1.2).
/// - Skips RFC 2965 `$`-prefixed attributes (`$Path`, `$Version`).
/// - Serializes cookies in deterministic sorted key order.
/// - Zeroizes cookie values on drop and redacts all values in `Debug`.
pub struct SessionCookieSet {
    region: Region,
    cookies: BTreeMap<String, String>,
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
    /// Rejects control characters and empty cookie sets.
    pub fn parse_header(region: Region, raw_cookie_header: &str) -> Result<Self, PhotosError> {
        let mut set = Self::new(region);
        for part in raw_cookie_header.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((raw_name, raw_val)) = trimmed.split_once('=') else {
                continue;
            };
            let name = raw_name.trim();
            if name.is_empty() || name.starts_with('$') {
                continue;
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

    /// Inserts or replaces a single cookie after validating against control characters.
    pub fn insert(&mut self, name: &str, value: &str) -> Result<(), PhotosError> {
        let name = name.trim();
        if name.is_empty() || name.starts_with('$') {
            return Err(PhotosError::InvalidInput("invalid cookie name"));
        }
        if name
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b';' || b == b'=')
        {
            return Err(PhotosError::InvalidInput(
                "invalid character in cookie name",
            ));
        }
        let cleaned = strip_surrounding_quotes(value.trim());
        if cleaned.is_empty()
            || cleaned
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == 0x7f || b == b';')
        {
            return Err(PhotosError::InvalidInput("invalid cookie value"));
        }
        self.cookies.insert(name.to_owned(), cleaned.to_owned());
        Ok(())
    }

    /// Returns `true` when all three core CloudKit Photos cookies are present
    /// (with case-insensitive matching for `X-APPLE-WEBAUTH-PCS-CloudKit`).
    pub fn has_required_cloudkit_cookies(&self) -> bool {
        let has_token = self.cookies.contains_key(REQUIRED_TOKEN_COOKIE);
        let has_trust = self.cookies.contains_key(REQUIRED_TRUST_COOKIE);
        let has_pcs = self
            .cookies
            .keys()
            .any(|k| k.eq_ignore_ascii_case(REQUIRED_CLOUDKIT_PCS_COOKIE));
        has_token && has_trust && has_pcs
    }

    /// Builds a deterministic, key-sorted `Cookie` header wrapped in [`SecretValue`].
    pub fn build_cookie_header(&self) -> Result<SecretValue, PhotosError> {
        if self.cookies.is_empty() {
            return Err(PhotosError::InvalidInput("no session cookies configured"));
        }
        let mut out = String::new();
        for (idx, (k, v)) in self.cookies.iter().enumerate() {
            if idx > 0 {
                out.push_str("; ");
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v);
        }
        SecretValue::new(out).map_err(PhotosError::from)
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
        for val in self.cookies.values_mut() {
            val.zeroize();
        }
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

fn strip_surrounding_quotes(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw)
}
