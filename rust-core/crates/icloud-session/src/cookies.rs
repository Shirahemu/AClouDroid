//! Deterministic, bounded, zeroized iCloud web cookie parsing and serialization.
//!
//! Security invariants (flat regional cookie store):
//! - Only evidence-backed iCloud web session cookie names observed in `go-core` and
//!   `docs/AGENTS.md` are accepted. Unknown cookies in `Set-Cookie` responses are ignored
//!   (never stored or replayed), and unknown or duplicate cookie names in persisted/imported
//!   `Cookie` headers fail closed.
//! - Because `CookieSet` flattens cookies into a regional `Cookie` header shared across
//!   regional iCloud hosts (`*.icloud.com` or `*.icloud.com.cn`) without per-cookie metadata
//!   in `StoredSessionRecord`, non-deletion `Set-Cookie` entries MUST prove all of:
//!   - Explicit regional root `Domain` (`icloud.com`/`.icloud.com` for Global,
//!     `icloud.com.cn`/`.icloud.com.cn` for MainlandChina) — missing or narrower subdomain
//!     `Domain` fails closed rather than widening scope.
//!   - Explicit `Path=/` — missing or narrower `Path` fails closed rather than widening scope.
//!   - Explicit `Secure` attribute.
//!   - No positive `Max-Age` or future `Expires` (which cannot be enforced by flat header
//!     storage without widening lifetime; fails closed until structured per-cookie expiry
//!     storage is introduced).
//!   - No duplicate `Set-Cookie` attributes (ambiguous attributes fail closed).
//! - Deletion (`Max-Age <= 0`, `Expires <= now`, or empty value) validates any present
//!   `Domain`/`Path` without widening and removes any matching cookie.
//! - No generic raw cookie export is exposed on the public API.
//! - Zeroization clears owned Rust `String` buffers on drop, but cannot guarantee erasure
//!   of transient copies made inside HTTP/TLS/allocator buffers outside this crate.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use icloud_policy::{RequestScope, ValidatedUrl};
use icloud_transport::SecretValue;
use icloud_types::Region;
use zeroize::Zeroize;

use crate::error::SessionError;

const MAX_COOKIES: usize = 32;
const MAX_COOKIE_NAME_LEN: usize = 128;
const MAX_COOKIE_VALUE_LEN: usize = 4096;

/// Canonical required iCloud web cookie names documented in `docs/AGENTS.md` and `go-core`.
pub const COOKIE_WEBAUTH_TOKEN: &str = "X-APPLE-WEBAUTH-TOKEN";
pub const COOKIE_WEBAUTH_HSA_TRUST: &str = "X-APPLE-WEBAUTH-HSA-TRUST";
pub const COOKIE_WEBAUTH_PCS_CLOUDKIT: &str = "X-APPLE-WEBAUTH-PCS-CloudKit";
pub const COOKIE_WEBAUTH_PCS_PHOTOS: &str = "X-APPLE-WEBAUTH-PCS-Photos";

/// Evidence-backed iCloud web session cookie allowlist from `go-core` and `docs/AGENTS.md`.
///
/// Shared across session/auth and future service crates (e.g., Photos) so non-session or
/// tracking cookies are never stored or replayed.
const ALLOWED_SESSION_COOKIES: &[&str] = &[
    "X-APPLE-WEBAUTH-TOKEN",
    "X-APPLE-WEBAUTH-HSA-TRUST",
    "X-APPLE-WEBAUTH-VALIDATE",
    "X-APPLE-WEBAUTH-USER",
    "X-APPLE-WEBAUTH-LOGIN",
    "X-APPLE-DS-WEB-SESSION-TOKEN",
    "X-APPLE-WEBAUTH-PCS-CloudKit",
    "X-APPLE-WEBAUTH-PCS-Photos",
    "X-APPLE-WEBAUTH-PCS-Drive",
    "X-APPLE-WEBAUTH-PCS-Documents",
    "X-APPLE-WEBAUTH-PCS-Notes",
    "X-APPLE-WEBAUTH-PCS-Sharing",
    "X-APPLE-WEBAUTH-PCS-Mail",
    "X-APPLE-WEBAUTH-PCS-News",
    "X-APPLE-WEBAUTH-PCS-Safari",
];

fn canonical_allowed_cookie_name(name: &str) -> Option<&'static str> {
    ALLOWED_SESSION_COOKIES
        .iter()
        .copied()
        .find(|allowed| allowed.eq_ignore_ascii_case(name))
}

#[derive(Eq, PartialEq)]
struct SecretCookieValue {
    inner: String,
}

impl SecretCookieValue {
    fn new(value: String) -> Self {
        Self { inner: value }
    }

    fn as_str(&self) -> &str {
        &self.inner
    }
}

impl Clone for SecretCookieValue {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl Drop for SecretCookieValue {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretCookieValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Deterministic, sorted collection of allowlisted iCloud session cookies with redacted
/// `Debug` and zeroized secret values.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct CookieSet {
    entries: BTreeMap<String, SecretCookieValue>,
}

impl CookieSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a persisted/stored `Cookie` header string into a deterministic [`CookieSet`].
    ///
    /// - Strips surrounding double quotes (`"..."`) on values while preserving interior `=`
    ///   (such as base64 tokens), matching `go-core/session.go`.
    /// - Skips RFC 2965 `$`-prefixed attributes (`$Path`, `$Version`, `$Domain`).
    /// - Fails closed on malformed entries, non-allowlisted cookie names, or duplicate cookie
    ///   names (including case-variant duplicates, aligned with shared Photos cookie rules).
    pub fn parse_cookie_header(raw: &str) -> Result<Self, SessionError> {
        let mut set = Self::new();
        for part in raw.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() || trimmed.starts_with('$') {
                continue;
            }
            let Some((raw_name, raw_val)) = trimmed.split_once('=') else {
                return Err(SessionError::MalformedCookie);
            };
            let name = raw_name.trim();
            let val = strip_surrounding_quotes(raw_val.trim());
            validate_cookie_name(name)?;
            validate_cookie_value(val)?;
            let canonical =
                canonical_allowed_cookie_name(name).ok_or(SessionError::MalformedCookie)?;
            if set.entries.contains_key(canonical) {
                return Err(SessionError::MalformedCookie);
            }
            if !val.is_empty() {
                set.insert_canonical(canonical, val)?;
            }
        }
        Ok(set)
    }

    /// Applies `Set-Cookie` header values from an authenticated `RequestScope::Session(region)`
    /// response, returning `true` if the canonical allowlisted cookie set changed.
    pub fn apply_set_cookies_for_origin(
        &mut self,
        headers: &[SecretValue],
        origin: &ValidatedUrl,
    ) -> Result<bool, SessionError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.apply_set_cookies_for_origin_at(headers, origin, now_secs)
    }

    /// Deterministic clock variant of [`Self::apply_set_cookies_for_origin`].
    ///
    /// Security semantics for flat regional storage:
    /// - `origin` must be `RequestScope::Session(region)`; otherwise fails closed.
    /// - Non-allowlisted cookie names are ignored (never stored or replayed).
    /// - Duplicate attributes (`Domain`, `Path`, `Max-Age`, `Expires`, `SameSite`, `Secure`,
    ///   `HttpOnly`) fail closed (`MalformedCookie`).
    /// - Non-deletion allowlisted cookies require:
    ///   - Explicit `Domain` equal to the exact regional root (`icloud.com` or `icloud.com.cn`,
    ///     with optional single leading `.`). Missing or narrower subdomain `Domain` fails closed.
    ///   - Explicit `Path=/`. Missing or non-root `Path` fails closed.
    ///   - Explicit `Secure` attribute.
    ///   - No positive `Max-Age` (`> 0`) or future `Expires` (`> now_unix_secs`), which cannot
    ///     be enforced in flat header storage without widening lifetime.
    /// - Deletion (`Max-Age <= 0`, `Expires <= now_unix_secs`, or empty value) validates any
    ///   present `Domain`/`Path` without widening and removes any matching cookie.
    pub fn apply_set_cookies_for_origin_at(
        &mut self,
        headers: &[SecretValue],
        origin: &ValidatedUrl,
        now_unix_secs: i64,
    ) -> Result<bool, SessionError> {
        let RequestScope::Session(region) = origin.scope() else {
            return Err(SessionError::RegionMismatch);
        };
        let Some(origin_host) = origin.url().host_str() else {
            return Err(SessionError::RegionMismatch);
        };
        let origin_host_lower = origin_host.to_ascii_lowercase();

        let mut changed = false;
        for header in headers {
            let raw = header.expose_secret();
            let mut segments = raw.split(';');
            let Some(first) = segments.next() else {
                return Err(SessionError::MalformedCookie);
            };
            let first = first.trim();
            if first.is_empty() {
                return Err(SessionError::MalformedCookie);
            }
            let Some((raw_name, raw_val)) = first.split_once('=') else {
                return Err(SessionError::MalformedCookie);
            };
            let name = raw_name.trim();
            let val = strip_surrounding_quotes(raw_val.trim());
            validate_cookie_name(name)?;
            validate_cookie_value(val)?;

            // Ignore cookies outside the evidence-backed allowlist without failing the response.
            let Some(canonical) = canonical_allowed_cookie_name(name) else {
                continue;
            };

            let mut seen_secure = false;
            let mut seen_http_only = false;
            let mut seen_same_site = false;
            let mut domain_attr: Option<String> = None;
            let mut path_attr: Option<String> = None;
            let mut max_age: Option<i64> = None;
            let mut expires_unix: Option<i64> = None;

            for attr in segments {
                let attr = attr.trim();
                if attr.is_empty() {
                    continue;
                }
                if attr.eq_ignore_ascii_case("secure") {
                    if seen_secure {
                        return Err(SessionError::MalformedCookie);
                    }
                    seen_secure = true;
                    continue;
                }
                if attr.eq_ignore_ascii_case("httponly") {
                    if seen_http_only {
                        return Err(SessionError::MalformedCookie);
                    }
                    seen_http_only = true;
                    continue;
                }
                let Some((k, v)) = attr.split_once('=') else {
                    return Err(SessionError::MalformedCookie);
                };
                let key = k.trim();
                let val_attr = v.trim();
                if key.eq_ignore_ascii_case("domain") {
                    if domain_attr.is_some() {
                        return Err(SessionError::MalformedCookie);
                    }
                    domain_attr = Some(parse_and_check_domain_syntax(val_attr)?);
                } else if key.eq_ignore_ascii_case("path") {
                    if path_attr.is_some() {
                        return Err(SessionError::MalformedCookie);
                    }
                    if !val_attr.starts_with('/')
                        || val_attr.bytes().any(|b| b < 0x20 || b == 0x7f || b == b';')
                    {
                        return Err(SessionError::MalformedCookie);
                    }
                    path_attr = Some(val_attr.to_owned());
                } else if key.eq_ignore_ascii_case("max-age") {
                    if max_age.is_some() {
                        return Err(SessionError::MalformedCookie);
                    }
                    let secs = val_attr
                        .parse::<i64>()
                        .map_err(|_| SessionError::MalformedCookie)?;
                    max_age = Some(secs);
                } else if key.eq_ignore_ascii_case("expires") {
                    if expires_unix.is_some() {
                        return Err(SessionError::MalformedCookie);
                    }
                    let parsed =
                        parse_http_date_unix(val_attr).ok_or(SessionError::MalformedCookie)?;
                    expires_unix = Some(parsed);
                } else if key.eq_ignore_ascii_case("samesite") {
                    if seen_same_site
                        || !(val_attr.eq_ignore_ascii_case("none")
                            || val_attr.eq_ignore_ascii_case("lax")
                            || val_attr.eq_ignore_ascii_case("strict"))
                    {
                        return Err(SessionError::MalformedCookie);
                    }
                    seen_same_site = true;
                } else {
                    // Reject unknown attributes rather than guessing semantics.
                    return Err(SessionError::MalformedCookie);
                }
            }

            // RFC 6265 §5.3: Max-Age takes precedence over Expires.
            let expired_by_attr = match (max_age, expires_unix) {
                (Some(secs), _) => secs <= 0,
                (None, Some(exp)) => exp <= now_unix_secs,
                (None, None) => false,
            };
            let has_positive_expiration = match (max_age, expires_unix) {
                (Some(secs), _) => secs > 0,
                (None, Some(exp)) => exp > now_unix_secs,
                (None, None) => false,
            };
            let delete_requested = val.is_empty() || expired_by_attr;

            if delete_requested {
                // Safe root-scoped deletion: only delete a root-scoped regional cookie when
                // the Set-Cookie explicitly proves Secure + regional root Domain + Path=/.
                // Cross-region or untrusted Domain fails closed; host-only, narrower subdomain
                // Domain, missing/narrower Path, or non-Secure deletions are ignored so they
                // cannot delete root regional cookies.
                if let Some(domain) = domain_attr.as_deref() {
                    validate_deletion_domain(domain, &origin_host_lower, region)?;
                }
                let is_root_scoped_deletion = seen_secure
                    && path_attr.as_deref() == Some("/")
                    && domain_attr
                        .as_deref()
                        .is_some_and(|d| d == regional_root_suffix(region));
                if is_root_scoped_deletion && self.remove_canonical(canonical) {
                    changed = true;
                }
            } else {
                // Flat regional store: require explicit regional root Domain, explicit Path=/,
                // Secure, and reject unrepresentable positive Max-Age / future Expires.
                let Some(domain) = domain_attr.as_deref() else {
                    return Err(SessionError::MalformedCookie);
                };
                validate_regional_root_domain(domain, &origin_host_lower, region)?;
                if path_attr.as_deref() != Some("/") {
                    return Err(SessionError::MalformedCookie);
                }
                if !seen_secure {
                    return Err(SessionError::MalformedCookie);
                }
                if has_positive_expiration {
                    return Err(SessionError::MalformedCookie);
                }
                if self.insert_canonical(canonical, val)? {
                    changed = true;
                }
            }
        }
        Ok(changed)
    }

    /// Inserts or replaces a single allowlisted cookie, returning `true` if the set changed.
    pub fn set(&mut self, name: &str, value: &str) -> Result<bool, SessionError> {
        let name = name.trim();
        let value = strip_surrounding_quotes(value.trim());
        validate_cookie_name(name)?;
        validate_cookie_value(value)?;
        let canonical = canonical_allowed_cookie_name(name).ok_or(SessionError::MalformedCookie)?;
        if value.is_empty() {
            return Ok(self.remove_canonical(canonical));
        }
        self.insert_canonical(canonical, value)
    }

    /// Serializes all allowlisted cookies in deterministic sorted-key order into a redacted
    /// [`SecretValue`] strictly for internal wire/store use (no generic public export).
    pub(crate) fn to_cookie_header(&self) -> Result<Option<SecretValue>, SessionError> {
        if self.entries.is_empty() {
            return Ok(None);
        }
        let mut out = String::new();
        for (idx, (k, v)) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push_str("; ");
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v.as_str());
        }
        SecretValue::new(out)
            .map(Some)
            .map_err(|_| SessionError::MalformedCookie)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn has_ignore_case(&self, name: &str) -> bool {
        self.entries.keys().any(|k| k.eq_ignore_ascii_case(name))
    }

    pub fn has_auth_token(&self) -> bool {
        self.has_ignore_case(COOKIE_WEBAUTH_TOKEN)
    }

    pub fn has_hsa_trust(&self) -> bool {
        self.has_ignore_case(COOKIE_WEBAUTH_HSA_TRUST)
    }

    pub fn has_cloudkit_pcs(&self) -> bool {
        self.has_ignore_case(COOKIE_WEBAUTH_PCS_CLOUDKIT)
    }

    pub fn has_photos_pcs(&self) -> bool {
        self.has_ignore_case(COOKIE_WEBAUTH_PCS_PHOTOS)
    }

    /// Returns `true` when all three core iCloud web cookies (`X-APPLE-WEBAUTH-TOKEN`,
    /// `X-APPLE-WEBAUTH-HSA-TRUST`, `X-APPLE-WEBAUTH-PCS-CloudKit`) are present.
    pub fn has_required_web_cookies(&self) -> bool {
        self.has_auth_token() && self.has_hsa_trust() && self.has_cloudkit_pcs()
    }

    /// Zeroizes and removes all stored cookies.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    fn remove_canonical(&mut self, canonical: &str) -> bool {
        self.entries.remove(canonical).is_some()
    }

    fn insert_canonical(&mut self, canonical: &str, value: &str) -> Result<bool, SessionError> {
        if let Some(cur) = self.entries.get(canonical) {
            if cur.as_str() == value {
                return Ok(false);
            }
            self.entries.insert(
                canonical.to_owned(),
                SecretCookieValue::new(value.to_owned()),
            );
            return Ok(true);
        }

        if self.entries.len() >= MAX_COOKIES {
            return Err(SessionError::MalformedCookie);
        }
        self.entries.insert(
            canonical.to_owned(),
            SecretCookieValue::new(value.to_owned()),
        );
        Ok(true)
    }
}

impl fmt::Debug for CookieSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieSet")
            .field("count", &self.entries.len())
            .field("has_auth_token", &self.has_auth_token())
            .field("has_hsa_trust", &self.has_hsa_trust())
            .field("has_cloudkit_pcs", &self.has_cloudkit_pcs())
            .field("has_photos_pcs", &self.has_photos_pcs())
            .finish()
    }
}

fn parse_and_check_domain_syntax(raw_domain: &str) -> Result<String, SessionError> {
    if raw_domain.is_empty() || raw_domain.starts_with("..") || raw_domain.ends_with('.') {
        return Err(SessionError::MalformedCookie);
    }
    let stripped = raw_domain.strip_prefix('.').unwrap_or(raw_domain);
    if stripped.is_empty()
        || !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(SessionError::MalformedCookie);
    }
    Ok(stripped.to_ascii_lowercase())
}

fn regional_root_suffix(region: Region) -> &'static str {
    match region {
        Region::Global => "icloud.com",
        Region::MainlandChina => "icloud.com.cn",
    }
}

/// For non-deletion cookies in the flat regional store, `Domain` must be the exact regional
/// root (`icloud.com` or `icloud.com.cn`) and domain-match the sender host. Narrower
/// subdomains (e.g., `setup.icloud.com`) fail closed so they are never widened to sibling hosts.
fn validate_regional_root_domain(
    domain: &str,
    origin_host_lower: &str,
    region: Region,
) -> Result<(), SessionError> {
    let root = regional_root_suffix(region);
    if domain != root {
        return Err(SessionError::MalformedCookie);
    }
    let host_matches = origin_host_lower == root
        || origin_host_lower
            .strip_suffix(root)
            .is_some_and(|prefix| prefix.ends_with('.'));
    if !host_matches {
        return Err(SessionError::MalformedCookie);
    }
    Ok(())
}

/// For deletion cookies, `Domain` (if present) must belong to the explicit region and match
/// the sender host (no cross-region or untrusted deletion).
fn validate_deletion_domain(
    domain: &str,
    origin_host_lower: &str,
    region: Region,
) -> Result<(), SessionError> {
    let root = regional_root_suffix(region);
    let in_region = domain == root
        || domain
            .strip_suffix(root)
            .is_some_and(|prefix| prefix.ends_with('.'));
    if !in_region {
        return Err(SessionError::MalformedCookie);
    }
    let host_matches = origin_host_lower == domain
        || origin_host_lower
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'));
    if !host_matches {
        return Err(SessionError::MalformedCookie);
    }
    Ok(())
}

/// Parses RFC 7231 IMF-fixdate (e.g. `Thu, 01 Jan 1970 00:00:00 GMT` or `-` separated
/// Netscape cookie dates `Thu, 01-Jan-1970 00:00:00 GMT`) into Unix timestamp seconds.
fn parse_http_date_unix(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    let (_, rest) = trimmed.split_once(',')?;
    let tokens: Vec<&str> = rest
        .trim()
        .split([' ', '-'])
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.len() != 5 || !tokens[4].eq_ignore_ascii_case("gmt") {
        return None;
    }
    let day: u32 = tokens[0].parse().ok()?;
    let month: u32 = match tokens[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let mut year: i64 = tokens[2].parse().ok()?;
    if tokens[2].len() == 2 {
        year += if year >= 70 { 1900 } else { 2000 };
    }
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let mut time_parts = tokens[3].split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let min: i64 = time_parts.next()?.parse().ok()?;
    let sec: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    // Howard Hinnant's civil-from-days inverse for UTC Unix timestamp.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    Some(days_since_epoch * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn strip_surrounding_quotes(val: &str) -> &str {
    val.trim_matches('"')
}

fn validate_cookie_name(name: &str) -> Result<(), SessionError> {
    if name.is_empty() || name.len() > MAX_COOKIE_NAME_LEN {
        return Err(SessionError::MalformedCookie);
    }
    // RFC 6265 token characters: visible ASCII excluding separators.
    let valid = name.bytes().all(|b| {
        (0x21..=0x7e).contains(&b)
            && !matches!(
                b,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'{'
                    | b'}'
            )
    });
    if !valid {
        return Err(SessionError::MalformedCookie);
    }
    Ok(())
}

fn validate_cookie_value(val: &str) -> Result<(), SessionError> {
    if val.len() > MAX_COOKIE_VALUE_LEN {
        return Err(SessionError::MalformedCookie);
    }
    // Reject control characters, whitespace, semicolons, and non-ASCII bytes.
    let valid = val.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b';');
    if !valid {
        return Err(SessionError::MalformedCookie);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use icloud_policy::validate;

    #[test]
    fn deterministic_sorted_serialization_and_duplicate_header_rejection()
    -> Result<(), SessionError> {
        let raw = r#"x-apple-webauth-pcs-cloudkit="pcs=="; X-APPLE-WEBAUTH-TOKEN="v=2:t=SYNTH=="; $Path=/; $Version=1; X-APPLE-WEBAUTH-HSA-TRUST="hsa=""#;
        let set = CookieSet::parse_cookie_header(raw)?;
        assert!(set.has_required_web_cookies());
        let header = set
            .to_cookie_header()?
            .ok_or(SessionError::MalformedCookie)?;
        assert_eq!(
            header.expose_secret(),
            "X-APPLE-WEBAUTH-HSA-TRUST=hsa=; X-APPLE-WEBAUTH-PCS-CloudKit=pcs==; X-APPLE-WEBAUTH-TOKEN=v=2:t=SYNTH=="
        );

        // Duplicate cookie names (exact or case-variant) in Cookie header fail closed.
        assert_eq!(
            CookieSet::parse_cookie_header("X-APPLE-WEBAUTH-TOKEN=a; x-apple-webauth-token=b"),
            Err(SessionError::MalformedCookie)
        );
        Ok(())
    }

    #[test]
    fn set_cookie_enforces_root_domain_path_secure_lifetime_and_no_duplicate_attrs()
    -> Result<(), SessionError> {
        let cn_origin = validate(
            "https://setup.icloud.com.cn/setup/ws/1/validate",
            RequestScope::Session(Region::MainlandChina),
        )?;
        let mut set = CookieSet::new();

        // Unknown cookie is ignored; explicit regional root Domain + Path=/ + Secure is accepted.
        let changed = set.apply_set_cookies_for_origin_at(
            &[
                SecretValue::new("TRACKING_COOKIE=ignore-me; Path=/; Secure")
                    .map_err(|_| SessionError::MalformedCookie)?,
                SecretValue::new(
                    "X-APPLE-WEBAUTH-TOKEN=\"tok-1\"; Domain=.icloud.com.cn; Path=/; Secure; HttpOnly",
                )
                .map_err(|_| SessionError::MalformedCookie)?,
            ],
            &cn_origin,
            1_700_000_000,
        )?;
        assert!(changed);
        assert_eq!(set.len(), 1);
        assert!(set.has_auth_token());

        // Reject missing Domain, narrower subdomain Domain, missing Path, narrower Path,
        // missing Secure, cross-region Domain, positive Max-Age, future Expires, and duplicate attrs.
        for bad in [
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Path=/; Secure",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=setup.icloud.com.cn; Path=/; Secure",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=.icloud.com.cn; Secure",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=.icloud.com.cn; Path=/setup; Secure",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=.icloud.com.cn; Path=/",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=.icloud.com; Path=/; Secure",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=.icloud.com.cn; Path=/; Secure; Max-Age=3600",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=.icloud.com.cn; Path=/; Secure; Expires=Thu, 01 Jan 2099 00:00:00 GMT",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=.icloud.com.cn; Domain=.icloud.com.cn; Path=/; Secure",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=.icloud.com.cn; Path=/; Path=/; Secure",
            "X-APPLE-WEBAUTH-TOKEN=tok-2; Domain=.icloud.com.cn; Path=/; Secure; Secure",
        ] {
            assert_eq!(
                set.apply_set_cookies_for_origin_at(
                    &[SecretValue::new(bad).map_err(|_| SessionError::MalformedCookie)?],
                    &cn_origin,
                    1_700_000_000,
                ),
                Err(SessionError::MalformedCookie),
                "{bad}"
            );
        }

        // Host-only, narrower subdomain Domain, missing/narrower Path, or non-Secure deletions
        // MUST NOT delete the root regional cookie.
        for non_root_del in [
            "X-APPLE-WEBAUTH-TOKEN=; Max-Age=0; Path=/; Secure",
            "X-APPLE-WEBAUTH-TOKEN=; Domain=setup.icloud.com.cn; Path=/; Secure; Max-Age=0",
            "X-APPLE-WEBAUTH-TOKEN=; Domain=.icloud.com.cn; Path=/setup; Secure; Max-Age=0",
            "X-APPLE-WEBAUTH-TOKEN=; Domain=.icloud.com.cn; Secure; Max-Age=0",
            "X-APPLE-WEBAUTH-TOKEN=; Domain=.icloud.com.cn; Path=/; Max-Age=0",
        ] {
            let changed = set.apply_set_cookies_for_origin_at(
                &[SecretValue::new(non_root_del).map_err(|_| SessionError::MalformedCookie)?],
                &cn_origin,
                1_700_000_000,
            )?;
            assert!(!changed, "{non_root_del}");
            assert!(
                set.has_auth_token(),
                "root cookie must remain: {non_root_del}"
            );
        }

        // Valid root-scoped deletion (Secure + regional root Domain + Path=/ + past Expires) deletes it.
        let expired = set.apply_set_cookies_for_origin_at(
            &[SecretValue::new(
                "X-APPLE-WEBAUTH-TOKEN=tok-1; Domain=.icloud.com.cn; Path=/; Secure; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            )
            .map_err(|_| SessionError::MalformedCookie)?],
            &cn_origin,
            1_700_000_000,
        )?;
        assert!(expired);
        assert!(!set.has_auth_token());
        Ok(())
    }
}
