//! Bounded validation of `/setup/ws/1/validate` and `/setup/ws/1/accountLogin` responses.
//!
//! Every discovered regional Apple service endpoint is normalized and validated through
//! [`icloud_policy::validate`] with `RequestScope::Session(region)`. Unchecked URLs or
//! cross-region endpoints are rejected fail-closed.

use std::collections::BTreeMap;
use std::fmt;

use icloud_policy::{RequestScope, ValidatedUrl, validate};
use icloud_transport::SecretValue;
use icloud_types::Region;
use serde::Deserialize;
use zeroize::Zeroize;

use crate::error::SessionError;

const MAX_SETUP_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_WEBSERVICES_ENTRIES: usize = 64;
const MAX_ENDPOINT_URL_LEN: usize = 512;
const MAX_DSID_LEN: usize = 64;
const MAX_TRUST_TOKENS: usize = 8;

/// Validated Apple Directory Services Identifier (DSID), redacted in `Debug`.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct Dsid {
    inner: String,
}

impl Dsid {
    pub fn parse(raw: &str) -> Result<Self, SessionError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_DSID_LEN
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(SessionError::InvalidValidationResponse);
        }
        Ok(Self {
            inner: trimmed.to_owned(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.inner
    }
}

impl Drop for Dsid {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for Dsid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dsid([REDACTED])")
    }
}

/// Policy-validated regional Apple service endpoints discovered from `/validate` or `/accountLogin`.
#[derive(Clone, Default)]
pub struct ServiceEndpoints {
    pub ck_database: Option<ValidatedUrl>,
    pub drive: Option<ValidatedUrl>,
    pub docs: Option<ValidatedUrl>,
    pub calendar: Option<ValidatedUrl>,
    pub contacts: Option<ValidatedUrl>,
    pub photos_upload: Option<ValidatedUrl>,
}

impl fmt::Debug for ServiceEndpoints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceEndpoints")
            .field("has_ck_database", &self.ck_database.is_some())
            .field("has_drive", &self.drive.is_some())
            .field("has_docs", &self.docs.is_some())
            .field("has_calendar", &self.calendar.is_some())
            .field("has_contacts", &self.contacts.is_some())
            .field("has_photos_upload", &self.photos_upload.is_some())
            .finish()
    }
}

/// Validated subset of `/setup/ws/1/validate` or `/setup/ws/1/accountLogin` JSON.
pub struct ValidatedSetupPayload {
    pub dsid: Dsid,
    pub hsa_version: Option<u8>,
    pub endpoints: ServiceEndpoints,
    pub trust_tokens: Vec<SecretValue>,
}

impl fmt::Debug for ValidatedSetupPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedSetupPayload")
            .field("dsid", &self.dsid)
            .field("hsa_version", &self.hsa_version)
            .field("endpoints", &self.endpoints)
            .field("trust_token_count", &self.trust_tokens.len())
            .finish()
    }
}

#[derive(Deserialize)]
struct RawSetupResponse {
    #[serde(rename = "dsInfo")]
    ds_info: Option<RawDsInfo>,
    #[serde(default)]
    webservices: BTreeMap<String, RawWebservice>,
    #[serde(rename = "trustTokens", default)]
    trust_tokens: Vec<String>,
}

#[derive(Deserialize)]
struct RawDsInfo {
    dsid: Option<String>,
    #[serde(rename = "hsaVersion")]
    hsa_version: Option<u8>,
}

#[derive(Deserialize)]
struct RawWebservice {
    url: Option<String>,
    status: Option<String>,
}

/// Parses and strictly validates a `/setup/ws/1/validate` or `/setup/ws/1/accountLogin` body
/// against the explicit account [`Region`].
pub fn parse_and_validate_setup_response(
    body: &[u8],
    region: Region,
) -> Result<ValidatedSetupPayload, SessionError> {
    if body.is_empty() || body.len() > MAX_SETUP_RESPONSE_BYTES {
        return Err(SessionError::InvalidValidationResponse);
    }

    let raw: RawSetupResponse =
        serde_json::from_slice(body).map_err(|_| SessionError::InvalidValidationResponse)?;

    if raw.webservices.len() > MAX_WEBSERVICES_ENTRIES || raw.trust_tokens.len() > MAX_TRUST_TOKENS
    {
        return Err(SessionError::InvalidValidationResponse);
    }

    let ds_info = raw.ds_info.ok_or(SessionError::InvalidValidationResponse)?;
    let dsid_raw = ds_info
        .dsid
        .as_deref()
        .ok_or(SessionError::InvalidValidationResponse)?;
    let dsid = Dsid::parse(dsid_raw)?;

    let endpoints = ServiceEndpoints {
        ck_database: extract_endpoint(&raw.webservices, "ckdatabasews", region)?,
        drive: extract_endpoint(&raw.webservices, "drivews", region)?,
        docs: extract_endpoint(&raw.webservices, "docws", region)?,
        calendar: extract_endpoint(&raw.webservices, "calendar", region)?,
        contacts: extract_endpoint(&raw.webservices, "contacts", region)?,
        photos_upload: extract_endpoint(&raw.webservices, "photosupload", region)?,
    };

    let mut trust_tokens = Vec::new();
    for tok in raw.trust_tokens {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            let secret =
                SecretValue::new(trimmed).map_err(|_| SessionError::InvalidValidationResponse)?;
            trust_tokens.push(secret);
        }
    }

    Ok(ValidatedSetupPayload {
        dsid,
        hsa_version: ds_info.hsa_version,
        endpoints,
        trust_tokens,
    })
}

fn extract_endpoint(
    webservices: &BTreeMap<String, RawWebservice>,
    key: &str,
    region: Region,
) -> Result<Option<ValidatedUrl>, SessionError> {
    let Some(ws) = webservices.get(key) else {
        return Ok(None);
    };
    if let Some(status) = ws.status.as_deref()
        && status.eq_ignore_ascii_case("inactive")
    {
        return Ok(None);
    }
    let Some(raw_url) = ws.url.as_deref() else {
        return Ok(None);
    };
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_ENDPOINT_URL_LEN {
        return Err(SessionError::InvalidValidationResponse);
    }
    let normalized = normalize_service_url(trimmed);
    let validated = validate(&normalized, RequestScope::Session(region))
        .map_err(SessionError::InvalidEndpoint)?;
    Ok(Some(validated))
}

/// Strips trailing slashes and Apple's redundant `:443` suffix (matching `go-core/account.go`).
fn normalize_service_url(raw: &str) -> String {
    let without_slash = raw.trim().trim_end_matches('/');
    without_slash
        .strip_suffix(":443")
        .unwrap_or(without_slash)
        .to_owned()
}
