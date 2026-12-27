//! Deterministic, bounded, zeroized iCloud web cookie parsing and serialization.
//!
//! Zeroization clears owned Rust `String` buffers on drop, but cannot guarantee erasure
//! of transient copies made inside HTTP/TLS/allocator buffers outside this crate.

use std::collections::BTreeMap;
use std::fmt;

use icloud_transport::SecretValue;
use zeroize::Zeroize;

use crate::error::SessionError;

const MAX_COOKIES: usize = 64;
const MAX_COOKIE_NAME_LEN: usize = 128;
const MAX_COOKIE_VALUE_LEN: usize = 4096;

/// Canonical required iCloud web cookie names documented in `docs/AGENTS.md` and `go-core`.
pub const COOKIE_WEBAUTH_TOKEN: &str = "X-APPLE-WEBAUTH-TOKEN";
pub const COOKIE_WEBAUTH_HSA_TRUST: &str = "X-APPLE-WEBAUTH-HSA-TRUST";
pub const COOKIE_WEBAUTH_PCS_CLOUDKIT: &str = "X-APPLE-WEBAUTH-PCS-CloudKit";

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

/// Deterministic, sorted collection of session cookies with redacted `Debug` and zeroized
/// secret values.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct CookieSet {
    entries: BTreeMap<String, SecretCookieValue>,
}

impl CookieSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a raw `Cookie` header string into a deterministic [`CookieSet`].
    ///
    /// - Strips surrounding double quotes (`"..."`) on values while preserving interior `=`
    ///   (such as base64 tokens), matching `go-core/session.go`.
    /// - Skips RFC 2965 `$`-prefixed attributes (`$Path`, `$Version`, `$Domain`).
    /// - Rejects malformed entries (missing `=`, empty/invalid name, control characters,
    ///   oversized names/values, or excess cookie count).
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
            if val.is_empty() {
                set.remove_ignore_case(name);
            } else {
                set.insert_canonical(name, val)?;
            }
        }
        Ok(set)
    }

    /// Applies `Set-Cookie` header values from an authenticated response, returning `true`
    /// if the canonical cookie set changed.
    ///
    /// Only the leading `name=value` pair before `;` is parsed; cookie attributes (`Path`,
    /// `Domain`, `Secure`, `HttpOnly`, `SameSite`, `Expires`, `Max-Age`) are inspected only
    /// to honor explicit deletion (`Max-Age=0` or empty value).
    pub fn apply_set_cookies(&mut self, headers: &[SecretValue]) -> Result<bool, SessionError> {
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

            let mut delete_requested = val.is_empty();
            for attr in segments {
                let attr = attr.trim();
                if let Some((k, v)) = attr.split_once('=')
                    && k.trim().eq_ignore_ascii_case("max-age")
                    && v.trim().parse::<i64>().is_ok_and(|secs| secs <= 0)
                {
                    delete_requested = true;
                }
            }

            if delete_requested {
                if self.remove_ignore_case(name) {
                    changed = true;
                }
            } else if self.insert_canonical(name, val)? {
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Inserts or replaces a single validated cookie, returning `true` if the set changed.
    pub fn set(&mut self, name: &str, value: &str) -> Result<bool, SessionError> {
        let name = name.trim();
        let value = strip_surrounding_quotes(value.trim());
        validate_cookie_name(name)?;
        validate_cookie_value(value)?;
        if value.is_empty() {
            return Ok(self.remove_ignore_case(name));
        }
        self.insert_canonical(name, value)
    }

    /// Serializes all cookies in deterministic sorted-key order into a redacted [`SecretValue`].
    pub fn to_cookie_header(&self) -> Result<Option<SecretValue>, SessionError> {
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

    pub fn get_ignore_case(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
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

    /// Returns `true` when all three core iCloud web cookies (`X-APPLE-WEBAUTH-TOKEN`,
    /// `X-APPLE-WEBAUTH-HSA-TRUST`, `X-APPLE-WEBAUTH-PCS-CloudKit`) are present.
    pub fn has_required_web_cookies(&self) -> bool {
        self.has_auth_token() && self.has_hsa_trust() && self.has_cloudkit_pcs()
    }

    /// Zeroizes and removes all stored cookies.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    fn remove_ignore_case(&mut self, name: &str) -> bool {
        let existing_key = self
            .entries
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .cloned();
        match existing_key {
            Some(key) => {
                self.entries.remove(&key);
                true
            }
            None => false,
        }
    }

    fn insert_canonical(&mut self, name: &str, value: &str) -> Result<bool, SessionError> {
        let existing_key = self
            .entries
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .cloned();

        if let Some(key) = existing_key {
            if key == name
                && self
                    .entries
                    .get(&key)
                    .is_some_and(|cur| cur.as_str() == value)
            {
                return Ok(false);
            }
            self.entries.remove(&key);
            self.entries
                .insert(name.to_owned(), SecretCookieValue::new(value.to_owned()));
            return Ok(true);
        }

        if self.entries.len() >= MAX_COOKIES {
            return Err(SessionError::MalformedCookie);
        }
        self.entries
            .insert(name.to_owned(), SecretCookieValue::new(value.to_owned()));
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
            .finish()
    }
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
