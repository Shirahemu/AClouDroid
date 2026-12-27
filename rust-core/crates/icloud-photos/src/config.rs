//! Typed service endpoints, region-bound session context, signed media URLs,
//! and explicit bounded limits.

use std::fmt;

use icloud_policy::{RequestScope, ValidatedUrl, validate};
use icloud_types::Region;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use crate::error::PhotosError;

/// Default CloudKit web build identifier from the Photos protocol contract.
pub const DEFAULT_CLIENT_BUILD_NUMBER: &str = "2422Hotfix23";

/// Default CloudKit web mastering identifier from the Photos protocol contract.
pub const DEFAULT_CLIENT_MASTERING_NUMBER: &str = "2422Hotfix23";

/// Default stable User-Agent header for CloudKit Photos requests.
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";

/// Primary CloudKit Photos zone name.
pub const PRIMARY_SYNC_ZONE: &str = "PrimarySync";

/// Minimum allowed CloudKit `resultsLimit` for asset queries (`docs/PITFALLS.md` §14).
pub const MIN_QUERY_RESULTS_LIMIT: u16 = 2;

/// Maximum allowed CloudKit `resultsLimit` for asset/album queries.
pub const MAX_QUERY_RESULTS_LIMIT: u16 = 200;

/// Default `resultsLimit` for paginated asset queries.
pub const DEFAULT_QUERY_RESULTS_LIMIT: u16 = 100;

/// Unreserved RFC 3986 characters safe in query values.
const QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Explicit limits for CloudKit JSON API operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhotosLimits {
    /// Maximum allowed CloudKit JSON API response size in bytes.
    pub max_api_response_bytes: u64,
    /// Maximum allowed CloudKit JSON API request payload size in bytes.
    pub max_api_request_bytes: usize,
    /// Maximum number of record names accepted in a single `refresh_asset_urls` lookup batch.
    pub max_lookup_batch_size: usize,
    /// Maximum number of records accepted in a single decoded JSON page.
    pub max_records_per_page: usize,
    /// Default pagination bounds for multi-page operations (albums, recently-deleted IDs).
    pub pagination: PaginationLimits,
}

impl Default for PhotosLimits {
    fn default() -> Self {
        Self {
            max_api_response_bytes: 16 * 1024 * 1024,
            max_api_request_bytes: 512 * 1024,
            max_lookup_batch_size: 200,
            max_records_per_page: 2_000,
            pagination: PaginationLimits::default(),
        }
    }
}

impl PhotosLimits {
    pub fn validate(&self) -> Result<(), PhotosError> {
        if self.max_api_response_bytes == 0
            || self.max_api_request_bytes == 0
            || self.max_lookup_batch_size == 0
            || self.max_records_per_page == 0
        {
            return Err(PhotosError::InvalidInput("API limits must be non-zero"));
        }
        self.pagination.validate()?;
        Ok(())
    }
}

/// Independent size limits for read-only signed CDN media downloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MediaDownloadLimits {
    /// Maximum bytes allowed for full original/video downloads (default 512 MiB).
    pub max_media_bytes: u64,
    /// Maximum bytes allowed for thumbnail/preview downloads (default 16 MiB).
    pub max_thumbnail_bytes: u64,
    /// Maximum bytes buffered before deciding container magic bytes (default 64 bytes).
    pub magic_probe_bytes: usize,
}

impl Default for MediaDownloadLimits {
    fn default() -> Self {
        Self {
            max_media_bytes: 512 * 1024 * 1024,
            max_thumbnail_bytes: 16 * 1024 * 1024,
            magic_probe_bytes: 64,
        }
    }
}

impl MediaDownloadLimits {
    pub fn validate(&self) -> Result<(), PhotosError> {
        if self.max_media_bytes == 0 || self.max_thumbnail_bytes == 0 || self.magic_probe_bytes < 16
        {
            return Err(PhotosError::InvalidInput(
                "Media download limits must be non-zero and probe at least 16 bytes",
            ));
        }
        Ok(())
    }
}

/// Explicit bounds for multi-page CloudKit queries and incremental sync loops.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaginationLimits {
    /// Maximum number of pages a bounded pager will fetch before aborting.
    pub max_pages: usize,
    /// Maximum number of distinct cursors tracked for cycle detection.
    pub max_tracked_cursors: usize,
}

impl Default for PaginationLimits {
    fn default() -> Self {
        Self {
            max_pages: 50,
            max_tracked_cursors: 256,
        }
    }
}

impl PaginationLimits {
    pub fn validate(&self) -> Result<(), PhotosError> {
        if self.max_pages == 0 || self.max_tracked_cursors < self.max_pages {
            return Err(PhotosError::InvalidInput(
                "Pagination limits must have max_pages > 0 and max_tracked_cursors >= max_pages",
            ));
        }
        Ok(())
    }
}

/// Validated, privacy-redacted signed media URL restricted to [`RequestScope::CookieFree`].
///
/// Treated as a secret: `Debug` redacts the URL completely and `Display` is intentionally
/// not implemented so signed query tokens never leak into logs or error messages.
#[derive(Clone)]
pub struct SignedMediaUrl {
    validated: ValidatedUrl,
}

impl SignedMediaUrl {
    /// Validates a signed CDN URL under `RequestScope::CookieFree`.
    pub fn parse(raw: &str) -> Result<Self, PhotosError> {
        let validated = validate(raw, RequestScope::CookieFree)?;
        Ok(Self { validated })
    }

    /// Returns the underlying policy-validated URL for transport execution.
    pub fn as_validated_url(&self) -> &ValidatedUrl {
        &self.validated
    }

    /// Returns the host name only (never path or signed query string) for safe diagnostics.
    pub fn host_str(&self) -> Option<&str> {
        self.validated.url().host_str()
    }
}

impl PartialEq for SignedMediaUrl {
    fn eq(&self, other: &Self) -> bool {
        self.validated.url().as_str() == other.validated.url().as_str()
    }
}

impl Eq for SignedMediaUrl {}

impl fmt::Debug for SignedMediaUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedMediaUrl([REDACTED])")
    }
}

/// Supported read-only CloudKit Photos endpoint paths.
///
/// Write/mutating paths (such as `records/modify`) are excluded by construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadOnlyPhotosEndpoint {
    ZonesList,
    RecordsQuery,
    RecordsChanges,
    RecordsLookup,
    InternalRecordsQueryBatch,
}

impl ReadOnlyPhotosEndpoint {
    pub const fn as_path_suffix(self) -> &'static str {
        match self {
            Self::ZonesList => "zones/list",
            Self::RecordsQuery => "records/query",
            Self::RecordsChanges => "records/changes",
            Self::RecordsLookup => "records/lookup",
            Self::InternalRecordsQueryBatch => "internal/records/query/batch",
        }
    }

    pub fn from_path_suffix(suffix: &str) -> Option<Self> {
        match suffix {
            "zones/list" => Some(Self::ZonesList),
            "records/query" => Some(Self::RecordsQuery),
            "records/changes" => Some(Self::RecordsChanges),
            "records/lookup" => Some(Self::RecordsLookup),
            "internal/records/query/batch" => Some(Self::InternalRecordsQueryBatch),
            _ => None,
        }
    }
}

const PHOTOS_PRIVATE_PATH_PREFIX: &str = "/database/1/com.apple.photos.cloud/production/private/";

/// Verifies that a host is a scoped CloudKit Photos database host (`ckdatabasews` or
/// `<partition>-ckdatabasews`) for the explicit [`Region`].
pub fn is_scoped_ckdatabase_host(host: &str, region: Region) -> bool {
    let suffix = match region {
        Region::Global => "icloud.com",
        Region::MainlandChina => "icloud.com.cn",
    };
    let bare = format!("ckdatabasews.{suffix}");
    if host == bare {
        return true;
    }
    let partitioned_suffix = format!("-ckdatabasews.{suffix}");
    if let Some(prefix) = host.strip_suffix(&partitioned_suffix) {
        return !prefix.is_empty()
            && prefix.len() <= 32
            && prefix.bytes().all(|b| b.is_ascii_alphanumeric());
    }
    false
}

/// Defensively validates that a [`ValidatedUrl`] targets an allowed read-only Photos
/// CloudKit endpoint on a region-scoped `ckdatabasews` origin under `RequestScope::Session`.
pub fn validate_read_only_photos_api_url(url: &ValidatedUrl) -> Result<Region, PhotosError> {
    let RequestScope::Session(region) = url.scope() else {
        return Err(PhotosError::InvalidInput(
            "CloudKit API request requires Session(Region) scope",
        ));
    };
    let parsed = url.url();
    let Some(host) = parsed.host_str() else {
        return Err(PhotosError::InvalidInput("CloudKit API URL missing host"));
    };
    if !is_scoped_ckdatabase_host(host, region) {
        return Err(PhotosError::InvalidInput(
            "CloudKit API URL host is not a scoped ckdatabasews origin",
        ));
    }
    let Some(suffix) = parsed.path().strip_prefix(PHOTOS_PRIVATE_PATH_PREFIX) else {
        return Err(PhotosError::InvalidInput(
            "CloudKit API URL path is outside the Photos private database prefix",
        ));
    };
    if ReadOnlyPhotosEndpoint::from_path_suffix(suffix).is_none() {
        return Err(PhotosError::InvalidInput(
            "CloudKit API URL path is not a supported read-only Photos endpoint",
        ));
    }
    Ok(region)
}

/// Session-bound CloudKit Photos service context.
///
/// Enforces explicit region routing, validated `ckdatabasews` origin, and stable
/// `dsid` / `client_id` parameters. No raw endpoint bypass or silent region failover.
#[derive(Clone)]
pub struct PhotosServiceContext {
    region: Region,
    ck_database_origin: ValidatedUrl,
    dsid: String,
    client_id: String,
    client_build_number: String,
    client_mastering_number: String,
    user_agent: String,
}

impl PhotosServiceContext {
    /// Constructs and validates a session-bound Photos CloudKit context.
    ///
    /// `raw_ck_database_url` is validated against `RequestScope::Session(region)` and
    /// normalized to canonical `https://{host}` (stripping default `:443` and trailing `/`).
    /// URLs containing non-root paths, query strings, fragments, userinfo, non-HTTPS schemes,
    /// untrusted hosts, or cross-region hosts are rejected fail-closed.
    pub fn new(
        region: Region,
        raw_ck_database_url: &str,
        dsid: impl Into<String>,
        client_id: impl Into<String>,
    ) -> Result<Self, PhotosError> {
        let trimmed = raw_ck_database_url.trim().trim_end_matches('/');
        let parsed = validate(trimmed, RequestScope::Session(region))?;
        let url = parsed.url();
        if url.query().is_some() || (url.path() != "/" && !url.path().is_empty()) {
            return Err(PhotosError::InvalidInput(
                "ckDatabaseUrl must be an origin without path or query",
            ));
        }
        let host = url
            .host_str()
            .ok_or(PhotosError::InvalidInput("ckDatabaseUrl missing host"))?;
        if !is_scoped_ckdatabase_host(host, region) {
            return Err(PhotosError::InvalidInput(
                "ckDatabaseUrl host must be a scoped ckdatabasews origin",
            ));
        }
        let canonical_origin = format!("https://{host}");
        let ck_database_origin = validate(&canonical_origin, RequestScope::Session(region))?;

        let dsid = validate_non_empty_token(dsid.into(), "dsid", 64)?;
        let client_id = validate_non_empty_token(client_id.into(), "client_id", 128)?;

        Ok(Self {
            region,
            ck_database_origin,
            dsid,
            client_id,
            client_build_number: DEFAULT_CLIENT_BUILD_NUMBER.to_owned(),
            client_mastering_number: DEFAULT_CLIENT_MASTERING_NUMBER.to_owned(),
            user_agent: DEFAULT_USER_AGENT.to_owned(),
        })
    }

    /// Overrides the CloudKit build/mastering identifiers (validated ASCII tokens).
    pub fn with_build_numbers(
        mut self,
        build: impl Into<String>,
        mastering: impl Into<String>,
    ) -> Result<Self, PhotosError> {
        self.client_build_number = validate_non_empty_token(build.into(), "clientBuildNumber", 64)?;
        self.client_mastering_number =
            validate_non_empty_token(mastering.into(), "clientMasteringNumber", 64)?;
        Ok(self)
    }

    /// Overrides the `User-Agent` header value.
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Result<Self, PhotosError> {
        let ua = user_agent.into();
        if ua.is_empty()
            || ua.len() > 512
            || ua
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == 0x7f || b < 0x20)
        {
            return Err(PhotosError::InvalidInput("invalid user_agent"));
        }
        self.user_agent = ua;
        Ok(self)
    }

    pub const fn region(&self) -> Region {
        self.region
    }

    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Builds a policy-validated CloudKit Photos endpoint URL for a supported read-only
    /// [`ReadOnlyPhotosEndpoint`].
    ///
    /// Query parameters are percent-encoded and the resulting URL is re-validated through
    /// `icloud_policy::validate` and [`validate_read_only_photos_api_url`].
    pub fn endpoint_url(
        &self,
        endpoint: ReadOnlyPhotosEndpoint,
    ) -> Result<ValidatedUrl, PhotosError> {
        let path_suffix = endpoint.as_path_suffix();

        let host = self
            .ck_database_origin
            .url()
            .host_str()
            .ok_or(PhotosError::InvalidInput("missing validated host"))?;

        let build = utf8_percent_encode(&self.client_build_number, QUERY_ENCODE_SET);
        let mastering = utf8_percent_encode(&self.client_mastering_number, QUERY_ENCODE_SET);
        let client_id = utf8_percent_encode(&self.client_id, QUERY_ENCODE_SET);
        let dsid = utf8_percent_encode(&self.dsid, QUERY_ENCODE_SET);

        let full = format!(
            "https://{host}{PHOTOS_PRIVATE_PATH_PREFIX}{path_suffix}\
             ?clientBuildNumber={build}\
             &clientMasteringNumber={mastering}\
             &clientId={client_id}\
             &dsid={dsid}\
             &remapEnums=true\
             &getCurrentSyncToken=true"
        );

        let validated = validate(&full, RequestScope::Session(self.region))?;
        let _ = validate_read_only_photos_api_url(&validated)?;
        Ok(validated)
    }
}

impl fmt::Debug for PhotosServiceContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhotosServiceContext")
            .field("region", &self.region)
            .field("ck_database_origin", &self.ck_database_origin)
            .field("dsid", &"[REDACTED]")
            .field("client_id_len", &self.client_id.len())
            .field("client_build_number", &self.client_build_number)
            .finish()
    }
}

fn validate_non_empty_token(
    raw: String,
    _field: &'static str,
    max_len: usize,
) -> Result<String, PhotosError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(PhotosError::InvalidInput("invalid context token"));
    }
    Ok(trimmed.to_owned())
}
