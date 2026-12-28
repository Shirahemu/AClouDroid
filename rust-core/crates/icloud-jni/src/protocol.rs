//! Versioned strict UTF-8 JSON DTOs and explicit size bounds for `icloud-jni`.
//!
//! Security & privacy invariants:
//! - Every JSON DTO crosses JNI as strict UTF-8 `jbyteArray` (never Modified UTF-8 `jstring`)
//!   and is strictly bounded to `MAX_DTO_JSON_BYTES` (1 MiB).
//! - Secrets (`appleId`, `password`, 2FA `code`, `dsid`, `cookieHeader`) are NEVER embedded
//!   in JSON DTOs; they cross JNI as separate bounded `jbyteArray` parameters and are wiped
//!   immediately after handoff.
//! - Raw signed CDN URLs, `ckdatabasews` endpoints, cookies, HTTP headers, and DSIDs are
//!   never present in any DTO.

use std::collections::BTreeMap;

use icloud_photos_facade::{
    AlbumAssetsRequest, AlbumKind, BinaryMetadataStatus, ByteRange, ChangesRequest,
    CloudKitServerErrorCode, ContentRange, CountsRequest, ExpectedMediaKind, FacadeAlbum,
    FacadeAlbumAssetsPage, FacadeAlbumRelation, FacadeMasterPayload, FacadeMediaDownloadRequest,
    FacadeMediaDownloadResult, FacadePhotoChangesPage, FacadePhotoItem, FacadePhotoPage,
    FacadeRefreshUrlsResult, FacadeRefreshedMediaHandles, FacadeSecondFactorChallenge,
    FacadeSessionStatus, FacadeTrustedPhone, LibraryCounts, LibraryPageRequest, MediaMagic,
    MediaSizeClass, MediaType, MediaVariant, PaginationLimits, PublishedMedia, RecentlyDeletedIds,
    RecentlyDeletedPageRequest, RecordError, RefreshUrlsRequest, Region, SessionStateKind,
    SessionSummary, SmartAlbum, SmartAlbumPageRequest, VerificationMethod, ZoneStatus,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{BridgeErrorCode, BridgeErrorDto, RecoveryReasonDto};

/// Current JNI ABI major version (breaking changes increment major).
pub const JNI_ABI_MAJOR: u32 = 1;
/// Current JNI ABI minor version (backward-compatible additions increment minor).
pub const JNI_ABI_MINOR: u32 = 0;
/// Current strict UTF-8 JSON DTO schema version.
pub const DTO_SCHEMA_VERSION: u32 = 1;

/// Maximum JSON DTO byte length in either direction (exact 1 MiB).
pub const MAX_DTO_JSON_BYTES: usize = 1_048_576;
/// Maximum secret byte array length for general secrets / cookie headers (16 KiB, matches
/// `secure-storage` `MAX_COOKIE_HEADER_BYTES` and exceeds `icloud-transport`'s 8 KiB header cap).
pub const MAX_SECRET_BYTES: usize = 16 * 1024;
/// Maximum Apple ID byte length in separate secret `ByteArray` (does not shrink RFC/UTF-8 IDs).
pub const MAX_APPLE_ID_BYTES: usize = 1_024;
/// Maximum password byte length in separate secret `ByteArray` (bounded DoS guard that does not
/// silently shrink `icloud-auth::SecretPassword` for long UTF-8 passphrases).
pub const MAX_PASSWORD_BYTES: usize = 4_096;
/// Maximum 2FA verification code byte length in separate secret `ByteArray`.
pub const MAX_VERIFICATION_CODE_BYTES: usize = 64;
/// Maximum DSID byte length across `SessionStore` callback (matches `icloud-session` `MAX_DSID_LEN`).
pub const MAX_DSID_BYTES: usize = 64;
/// Maximum `clientId` byte length across `SessionStore` callback (matches `secure-storage`).
pub const MAX_CLIENT_ID_BYTES: usize = 64;
/// Maximum safe ASCII `artifactKey` length for trusted-root `StagedFile` downloads.
pub const MAX_ARTIFACT_KEY_LEN: usize = 64;

/// Default bounded concurrent operations per bridge instance.
pub const DEFAULT_MAX_CONCURRENT_OPS: usize = 32;
/// Maximum configurable concurrent operations per bridge instance.
pub const MAX_CONFIGURABLE_CONCURRENT_OPS: usize = 64;
/// Maximum active bridge instances in one process.
pub const MAX_ACTIVE_BRIDGES: usize = 16;
/// Maximum tracked in-flight cancellation handles per bridge instance.
pub const MAX_CANCELLATION_HANDLES_PER_BRIDGE: usize = 64;
/// Maximum tracked pending 2FA attempts per bridge instance.
pub const MAX_AUTH_ATTEMPTS_PER_BRIDGE: usize = 16;
/// Bounded `SessionStore` callback worker queue depth.
pub const DEFAULT_STORE_QUEUE_CAPACITY: usize = 16;

/// Validated strict UTF-8 request JSON decoder enforcing <= 1 MiB and `schemaVersion == 1`.
pub fn decode_request_json<T: DeserializeOwned + VersionedDto>(
    bytes: &[u8],
) -> Result<T, BridgeErrorDto> {
    if bytes.len() > MAX_DTO_JSON_BYTES {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::PayloadTooLarge));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::InvalidUtf8))?;
    let dto: T = serde_json::from_str(text)
        .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest))?;
    if dto.schema_version() != DTO_SCHEMA_VERSION {
        return Err(BridgeErrorDto::simple(
            BridgeErrorCode::SchemaVersionMismatch,
        ));
    }
    Ok(dto)
}

/// Encodes a successful response envelope as strict UTF-8 JSON <= 1 MiB.
pub fn encode_success_envelope<T: Serialize>(
    data: T,
    committed: bool,
    cancelled_after_commit: bool,
) -> Vec<u8> {
    let envelope = ResponseEnvelope {
        schema_version: DTO_SCHEMA_VERSION,
        ok: true,
        committed,
        cancelled_after_commit,
        data: Some(data),
        error: None,
    };
    encode_envelope_checked(&envelope)
}

/// Encodes an error response envelope as strict UTF-8 JSON <= 1 MiB.
pub fn encode_error_envelope(error: BridgeErrorDto) -> Vec<u8> {
    let envelope: ResponseEnvelope<()> = ResponseEnvelope {
        schema_version: DTO_SCHEMA_VERSION,
        ok: false,
        committed: false,
        cancelled_after_commit: false,
        data: None,
        error: Some(error),
    };
    encode_envelope_checked(&envelope)
}

fn encode_envelope_checked<T: Serialize>(envelope: &ResponseEnvelope<T>) -> Vec<u8> {
    match serde_json::to_vec(envelope) {
        Ok(bytes) if bytes.len() <= MAX_DTO_JSON_BYTES => bytes,
        Ok(_) => {
            let err_env: ResponseEnvelope<()> = ResponseEnvelope {
                schema_version: DTO_SCHEMA_VERSION,
                ok: false,
                committed: false,
                cancelled_after_commit: false,
                data: None,
                error: Some(BridgeErrorDto::simple(BridgeErrorCode::PayloadTooLarge)),
            };
            serde_json::to_vec(&err_env)
                .unwrap_or_else(|_| crate::error::internal_panic_envelope_bytes())
        }
        Err(_) => crate::error::internal_panic_envelope_bytes(),
    }
}

/// Trait implemented by all inbound versioned JSON DTOs.
pub trait VersionedDto {
    fn schema_version(&self) -> u32;
}

/// Unified outer response envelope returned by every JNI bridge call.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseEnvelope<T> {
    pub schema_version: u32,
    pub ok: bool,
    /// `true` when an irreversible local commit (e.g., session establish or atomic file publish)
    /// completed before returning.
    pub committed: bool,
    /// `true` when cancellation arrived AFTER the irreversible commit-point had already
    /// succeeded. Callers MUST consume the committed result (or explicitly call `logout`) rather
    /// than treating the operation as cancelled.
    pub cancelled_after_commit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<BridgeErrorDto>,
}

// -----------------------------------------------------------------------------
// ABI Handshake DTOs
// -----------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AbiHandshakeRequestDto {
    pub schema_version: u32,
    pub expected_abi_major: u32,
    pub expected_abi_minor: u32,
    pub expected_dto_schema_version: u32,
}

impl VersionedDto for AbiHandshakeRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbiHandshakeResponseDto {
    pub abi_major: u32,
    pub abi_minor: u32,
    pub dto_schema_version: u32,
    pub max_dto_bytes: usize,
    pub max_secret_bytes: usize,
    pub max_concurrent_ops: usize,
    pub compatible: bool,
}

// -----------------------------------------------------------------------------
// Bridge Lifecycle & Region DTOs
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RegionDto {
    Global,
    MainlandChina,
}

impl From<RegionDto> for Region {
    fn from(value: RegionDto) -> Self {
        match value {
            RegionDto::Global => Self::Global,
            RegionDto::MainlandChina => Self::MainlandChina,
        }
    }
}

impl From<Region> for RegionDto {
    fn from(value: Region) -> Self {
        match value {
            Region::Global => Self::Global,
            Region::MainlandChina => Self::MainlandChina,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateBridgeRequestDto {
    pub schema_version: u32,
    pub region: RegionDto,
    #[serde(default)]
    pub max_concurrent_ops: Option<usize>,
    #[serde(default)]
    pub max_media_handles: Option<usize>,
    /// Trusted platform-owned root directory for generation-scoped `StagedFile` media downloads.
    /// Configured once by the trusted host layer at bridge creation; UI never supplies paths.
    #[serde(default)]
    pub staged_media_root: Option<String>,
}

impl VersionedDto for CreateBridgeRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateBridgeResponseDto {
    pub owner_id: u64,
    pub region: RegionDto,
    pub max_concurrent_ops: usize,
    pub status: SessionStatusDto,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnitResponseDto {
    pub done: bool,
}

// -----------------------------------------------------------------------------
// Session & Auth DTOs (Zero Secrets in JSON)
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionStateKindDto {
    SignedOut,
    Active,
    Expired,
    LoggedOut,
    CleanupPending,
}

impl From<SessionStateKind> for SessionStateKindDto {
    fn from(value: SessionStateKind) -> Self {
        match value {
            SessionStateKind::SignedOut => Self::SignedOut,
            SessionStateKind::Active => Self::Active,
            SessionStateKind::Expired => Self::Expired,
            SessionStateKind::LoggedOut => Self::LoggedOut,
            SessionStateKind::CleanupPending => Self::CleanupPending,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummaryDto {
    pub state: SessionStateKindDto,
    pub region: RegionDto,
    pub generation: u64,
    pub has_auth_token: bool,
    pub has_hsa_trust: bool,
    pub has_cloudkit_pcs: bool,
    pub has_ck_database_endpoint: bool,
    pub has_drive_endpoint: bool,
    pub has_docs_endpoint: bool,
    pub has_calendar_endpoint: bool,
    pub has_contacts_endpoint: bool,
    pub has_photos_upload_endpoint: bool,
}

impl From<SessionSummary> for SessionSummaryDto {
    fn from(value: SessionSummary) -> Self {
        Self {
            state: value.state.into(),
            region: value.region.into(),
            generation: value.generation,
            has_auth_token: value.has_auth_token,
            has_hsa_trust: value.has_hsa_trust,
            has_cloudkit_pcs: value.has_cloudkit_pcs,
            has_ck_database_endpoint: value.has_ck_database_endpoint,
            has_drive_endpoint: value.has_drive_endpoint,
            has_docs_endpoint: value.has_docs_endpoint,
            has_calendar_endpoint: value.has_calendar_endpoint,
            has_contacts_endpoint: value.has_contacts_endpoint,
            has_photos_upload_endpoint: value.has_photos_upload_endpoint,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStatusDto {
    pub owner_id: u64,
    pub summary: SessionSummaryDto,
    pub auth_in_progress: bool,
}

impl SessionStatusDto {
    pub fn from_facade(owner_id: u64, status: FacadeSessionStatus) -> Self {
        Self {
            owner_id,
            summary: status.summary.into(),
            auth_in_progress: status.auth_in_progress,
        }
    }
}

/// Opaque 2FA attempt handle bound to `(ownerId, attemptId, sessionGeneration)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpaqueAuthAttemptHandleDto {
    pub owner_id: u64,
    pub attempt_id: u64,
    pub session_generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedPhoneDto {
    pub id: u32,
    pub masked_number: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_mode: Option<String>,
}

impl From<FacadeTrustedPhone> for TrustedPhoneDto {
    fn from(value: FacadeTrustedPhone) -> Self {
        Self {
            id: value.id,
            masked_number: value.masked_number,
            push_mode: value.push_mode,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecondFactorChallengeDto {
    pub sms_only: bool,
    pub trusted_phones: Vec<TrustedPhoneDto>,
}

impl From<FacadeSecondFactorChallenge> for SecondFactorChallengeDto {
    fn from(value: FacadeSecondFactorChallenge) -> Self {
        Self {
            sms_only: value.sms_only,
            trusted_phones: value
                .trusted_phones
                .into_iter()
                .map(TrustedPhoneDto::from)
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BeginSignInRequestDto {
    pub schema_version: u32,
}

impl VersionedDto for BeginSignInRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestSmsCodeRequestDto {
    pub schema_version: u32,
    pub attempt: OpaqueAuthAttemptHandleDto,
    pub phone_id: u32,
}

impl VersionedDto for RequestSmsCodeRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationMethodKindDto {
    TrustedDevice,
    Sms,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifySecondFactorRequestDto {
    pub schema_version: u32,
    pub attempt: OpaqueAuthAttemptHandleDto,
    pub method: VerificationMethodKindDto,
    #[serde(default)]
    pub phone_id: Option<u32>,
}

impl VersionedDto for VerifySecondFactorRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl VerifySecondFactorRequestDto {
    pub fn to_verification_method(&self) -> Result<VerificationMethod, BridgeErrorDto> {
        match (self.method, self.phone_id) {
            (VerificationMethodKindDto::TrustedDevice, None) => {
                Ok(VerificationMethod::TrustedDevice)
            }
            (VerificationMethodKindDto::Sms, Some(phone_id)) => {
                Ok(VerificationMethod::Sms { phone_id })
            }
            _ => Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignInOutcomeDto {
    #[serde(rename_all = "camelCase")]
    SecondFactorRequired {
        attempt: OpaqueAuthAttemptHandleDto,
        challenge: SecondFactorChallengeDto,
    },
    #[serde(rename_all = "camelCase")]
    Authenticated { status: SessionStatusDto },
    #[serde(rename_all = "camelCase")]
    RecoveryRequired { reason: RecoveryReasonDto },
}

// -----------------------------------------------------------------------------
// Opaque Media Handle & Photos DTOs (Zero Raw Signed URLs)
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MediaVariantDto {
    Thumbnail,
    Medium,
    Original,
    VideoComplement,
}

impl From<MediaVariant> for MediaVariantDto {
    fn from(value: MediaVariant) -> Self {
        match value {
            MediaVariant::Thumbnail => Self::Thumbnail,
            MediaVariant::Medium => Self::Medium,
            MediaVariant::Original => Self::Original,
            MediaVariant::VideoComplement => Self::VideoComplement,
        }
    }
}

impl From<MediaVariantDto> for MediaVariant {
    fn from(value: MediaVariantDto) -> Self {
        match value {
            MediaVariantDto::Thumbnail => Self::Thumbnail,
            MediaVariantDto::Medium => Self::Medium,
            MediaVariantDto::Original => Self::Original,
            MediaVariantDto::VideoComplement => Self::VideoComplement,
        }
    }
}

/// Opaque media handle bound to `(ownerId, generation, tokenId, variant)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpaqueMediaHandleDto {
    pub owner_id: u64,
    pub generation: u64,
    pub token_id: u64,
    pub variant: MediaVariantDto,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MediaTypeDto {
    Image,
    Video,
    LivePhoto,
    Unknown,
}

impl From<MediaType> for MediaTypeDto {
    fn from(value: MediaType) -> Self {
        match value {
            MediaType::Image => Self::Image,
            MediaType::Video => Self::Video,
            MediaType::LivePhoto => Self::LivePhoto,
            MediaType::Unknown => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BinaryMetadataStatusDto {
    Absent,
    DeferredUnparsed,
}

impl From<BinaryMetadataStatus> for BinaryMetadataStatusDto {
    fn from(value: BinaryMetadataStatus) -> Self {
        match value {
            BinaryMetadataStatus::Absent => Self::Absent,
            BinaryMetadataStatus::DeferredUnparsed => Self::DeferredUnparsed,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasterPayloadDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_compl_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_orientation: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumb_handle: Option<OpaqueMediaHandleDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub med_handle: Option<OpaqueMediaHandleDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_handle: Option<OpaqueMediaHandleDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_compl_handle: Option<OpaqueMediaHandleDto>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoItemDto {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub master_id: Option<String>,
    pub filename: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_date_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_date_ms: Option<i64>,
    pub is_favorite: bool,
    pub is_hidden: bool,
    pub is_deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_expunged_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orientation: Option<u8>,
    pub media_type: MediaTypeDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub master: Option<MasterPayloadDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_change_tag: Option<String>,
    pub faces_metadata: BinaryMetadataStatusDto,
    pub location_metadata: BinaryMetadataStatusDto,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneStatusDto {
    pub zone_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_token: Option<String>,
}

impl From<ZoneStatus> for ZoneStatusDto {
    fn from(value: ZoneStatus) -> Self {
        Self {
            zone_name: value.zone_name,
            sync_token: value.sync_token,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoPageDto {
    pub owner_id: u64,
    pub generation: u64,
    pub photos: Vec<PhotoItemDto>,
    pub deleted_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation_marker: Option<String>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_token: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoChangesPageDto {
    pub owner_id: u64,
    pub generation: u64,
    pub photos: Vec<PhotoItemDto>,
    pub deleted_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_token: Option<String>,
    pub more_coming: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshedMediaHandlesDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumb_handle: Option<OpaqueMediaHandleDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub med_handle: Option<OpaqueMediaHandleDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_handle: Option<OpaqueMediaHandleDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_compl_handle: Option<OpaqueMediaHandleDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_compl_size_bytes: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordErrorDto {
    pub record_name: String,
    pub server_error_code: String,
}

impl From<RecordError> for RecordErrorDto {
    fn from(value: RecordError) -> Self {
        Self {
            record_name: value.record_name,
            server_error_code: match value.server_error_code {
                CloudKitServerErrorCode::BadRequest => "BAD_REQUEST",
                CloudKitServerErrorCode::NotFound => "NOT_FOUND",
                CloudKitServerErrorCode::AccessDenied => "ACCESS_DENIED",
                CloudKitServerErrorCode::Conflict => "CONFLICT",
                CloudKitServerErrorCode::QuotaExceeded => "QUOTA_EXCEEDED",
                CloudKitServerErrorCode::ZoneNotFound => "ZONE_NOT_FOUND",
                CloudKitServerErrorCode::ChangeTokenExpired => "CHANGE_TOKEN_EXPIRED",
                CloudKitServerErrorCode::AuthenticationFailed => "AUTHENTICATION_FAILED",
                CloudKitServerErrorCode::Throttled => "THROTTLED",
                CloudKitServerErrorCode::Other => "OTHER",
            }
            .to_owned(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshUrlsResultDto {
    pub owner_id: u64,
    pub generation: u64,
    pub handles: BTreeMap<String, RefreshedMediaHandlesDto>,
    pub record_errors: Vec<RecordErrorDto>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlbumDto {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub raw_kind: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub position: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_type: Option<i64>,
    pub sort_ascending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imported_by_bundle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_change_tag: Option<String>,
}

impl From<FacadeAlbum> for AlbumDto {
    fn from(value: FacadeAlbum) -> Self {
        let (kind, raw_kind) = match value.kind {
            AlbumKind::UserAlbum => ("USER_ALBUM".to_owned(), 0),
            AlbumKind::Folder => ("FOLDER".to_owned(), 3),
            AlbumKind::Other(v) => ("OTHER".to_owned(), v),
        };
        Self {
            id: value.id,
            name: value.name,
            kind,
            raw_kind,
            parent_id: value.parent_id,
            position: value.position,
            sort_type: value.sort_type,
            sort_ascending: value.sort_ascending,
            imported_by_bundle: value.imported_by_bundle,
            record_change_tag: value.record_change_tag,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlbumsListDto {
    pub albums: Vec<AlbumDto>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlbumRelationDto {
    pub record_name: String,
    pub album_id: String,
    pub asset_id: String,
    pub position: i64,
    pub is_key_asset: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_change_tag: Option<String>,
}

impl From<FacadeAlbumRelation> for AlbumRelationDto {
    fn from(value: FacadeAlbumRelation) -> Self {
        Self {
            record_name: value.record_name,
            album_id: value.album_id,
            asset_id: value.asset_id,
            position: value.position,
            is_key_asset: value.is_key_asset,
            record_change_tag: value.record_change_tag,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlbumAssetsPageDto {
    pub owner_id: u64,
    pub generation: u64,
    pub photos: Vec<PhotoItemDto>,
    pub relations: Vec<AlbumRelationDto>,
    pub deleted_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation_marker: Option<String>,
    pub has_more: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentlyDeletedIdsDto {
    pub deleted_ids: Vec<String>,
    pub pages_fetched: usize,
}

impl From<RecentlyDeletedIds> for RecentlyDeletedIdsDto {
    fn from(value: RecentlyDeletedIds) -> Self {
        Self {
            deleted_ids: value.deleted_ids,
            pages_fetched: value.pages_fetched,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LibraryCountsDto {
    pub counts: BTreeMap<String, u64>,
}

impl From<LibraryCounts> for LibraryCountsDto {
    fn from(value: LibraryCounts) -> Self {
        Self {
            counts: value.counts,
        }
    }
}

// -----------------------------------------------------------------------------
// Photos Request DTOs
// -----------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaginationLimitsDto {
    pub max_pages: usize,
    pub max_tracked_cursors: usize,
}

impl From<PaginationLimitsDto> for PaginationLimits {
    fn from(value: PaginationLimitsDto) -> Self {
        Self {
            max_pages: value.max_pages,
            max_tracked_cursors: value.max_tracked_cursors,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LibraryPageRequestDto {
    pub schema_version: u32,
    #[serde(default)]
    pub continuation_marker: Option<String>,
    pub results_limit: u16,
}

impl VersionedDto for LibraryPageRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl From<LibraryPageRequestDto> for LibraryPageRequest {
    fn from(value: LibraryPageRequestDto) -> Self {
        Self {
            continuation_marker: value.continuation_marker,
            results_limit: value.results_limit,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangesRequestDto {
    pub schema_version: u32,
    #[serde(default)]
    pub sync_token: Option<String>,
    pub results_limit: u16,
}

impl VersionedDto for ChangesRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl From<ChangesRequestDto> for ChangesRequest {
    fn from(value: ChangesRequestDto) -> Self {
        Self {
            sync_token: value.sync_token,
            results_limit: value.results_limit,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RefreshUrlsRequestDto {
    pub schema_version: u32,
    pub master_record_names: Vec<String>,
}

impl VersionedDto for RefreshUrlsRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl From<RefreshUrlsRequestDto> for RefreshUrlsRequest {
    fn from(value: RefreshUrlsRequestDto) -> Self {
        Self {
            master_record_names: value.master_record_names,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecentlyDeletedPageRequestDto {
    pub schema_version: u32,
    #[serde(default)]
    pub continuation_marker: Option<String>,
    pub results_limit: u16,
}

impl VersionedDto for RecentlyDeletedPageRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl From<RecentlyDeletedPageRequestDto> for RecentlyDeletedPageRequest {
    fn from(value: RecentlyDeletedPageRequestDto) -> Self {
        Self {
            continuation_marker: value.continuation_marker,
            results_limit: value.results_limit,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecentlyDeletedIdsRequestDto {
    pub schema_version: u32,
    #[serde(default)]
    pub start_continuation_marker: Option<String>,
    #[serde(default)]
    pub pagination: Option<PaginationLimitsDto>,
}

impl VersionedDto for RecentlyDeletedIdsRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FetchAlbumsRequestDto {
    pub schema_version: u32,
    #[serde(default)]
    pub pagination: Option<PaginationLimitsDto>,
}

impl VersionedDto for FetchAlbumsRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlbumAssetsRequestDto {
    pub schema_version: u32,
    pub album_id: String,
    #[serde(default)]
    pub continuation_marker: Option<String>,
    pub results_limit: u16,
}

impl VersionedDto for AlbumAssetsRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl From<AlbumAssetsRequestDto> for AlbumAssetsRequest {
    fn from(value: AlbumAssetsRequestDto) -> Self {
        Self {
            album_id: value.album_id,
            continuation_marker: value.continuation_marker,
            results_limit: value.results_limit,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SmartAlbumPageRequestDto {
    pub schema_version: u32,
    pub smart_album: String,
    #[serde(default)]
    pub continuation_marker: Option<String>,
    pub results_limit: u16,
}

impl VersionedDto for SmartAlbumPageRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl TryFrom<SmartAlbumPageRequestDto> for SmartAlbumPageRequest {
    type Error = BridgeErrorDto;

    fn try_from(value: SmartAlbumPageRequestDto) -> Result<Self, Self::Error> {
        let smart_album = SmartAlbum::parse(&value.smart_album)
            .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest))?;
        Ok(Self {
            smart_album,
            continuation_marker: value.continuation_marker,
            results_limit: value.results_limit,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CountsRequestDto {
    pub schema_version: u32,
    pub index_count_ids: Vec<String>,
}

impl VersionedDto for CountsRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl From<CountsRequestDto> for CountsRequest {
    fn from(value: CountsRequestDto) -> Self {
        Self {
            index_count_ids: value.index_count_ids,
        }
    }
}

// -----------------------------------------------------------------------------
// Media Download DTOs (StagedFile only over JSON; avoids JNI byte[] OOM)
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MediaSizeClassDto {
    Thumbnail,
    FullMedia,
}

impl From<MediaSizeClassDto> for MediaSizeClass {
    fn from(value: MediaSizeClassDto) -> Self {
        match value {
            MediaSizeClassDto::Thumbnail => Self::Thumbnail,
            MediaSizeClassDto::FullMedia => Self::FullMedia,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExpectedMediaKindDto {
    AnySupportedMedia,
    PreviewImage,
}

impl From<ExpectedMediaKindDto> for ExpectedMediaKind {
    fn from(value: ExpectedMediaKindDto) -> Self {
        match value {
            ExpectedMediaKindDto::AnySupportedMedia => Self::AnySupportedMedia,
            ExpectedMediaKindDto::PreviewImage => Self::PreviewImage,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ByteRangeDto {
    pub start: u64,
    #[serde(default)]
    pub end_inclusive: Option<u64>,
}

impl TryFrom<ByteRangeDto> for ByteRange {
    type Error = BridgeErrorDto;

    fn try_from(value: ByteRangeDto) -> Result<Self, Self::Error> {
        match value.end_inclusive {
            Some(end) => ByteRange::inclusive(value.start, end)
                .map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest)),
            None => Ok(ByteRange::from(value.start)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DownloadMediaRequestDto {
    pub schema_version: u32,
    pub handle: OpaqueMediaHandleDto,
    pub size_class: MediaSizeClassDto,
    pub expected_kind: ExpectedMediaKindDto,
    #[serde(default)]
    pub range: Option<ByteRangeDto>,
    #[serde(default)]
    pub max_bytes_override: Option<u64>,
    /// Safe ASCII artifact identifier (`[A-Za-z0-9_-]{1,64}`). The trusted bridge layer
    /// constructs the generation-scoped `temp_path` and `final_path` under `staged_media_root`
    /// with no-follow symlink checks; callers never supply arbitrary filesystem paths.
    pub artifact_key: String,
}

impl VersionedDto for DownloadMediaRequestDto {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl DownloadMediaRequestDto {
    pub fn into_facade_request(
        &self,
        resolved_handle: icloud_photos_facade::MediaHandle,
    ) -> Result<FacadeMediaDownloadRequest, BridgeErrorDto> {
        let range = match self.range {
            Some(r) => Some(ByteRange::try_from(r)?),
            None => None,
        };
        Ok(FacadeMediaDownloadRequest {
            handle: resolved_handle,
            size_class: self.size_class.into(),
            expected_kind: self.expected_kind.into(),
            range,
            max_bytes_override: self.max_bytes_override,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MediaMagicDto {
    Jpeg,
    Png,
    Gif,
    WebP,
    IsoBmff,
}

impl From<MediaMagic> for MediaMagicDto {
    fn from(value: MediaMagic) -> Self {
        match value {
            MediaMagic::Jpeg => Self::Jpeg,
            MediaMagic::Png => Self::Png,
            MediaMagic::Gif => Self::Gif,
            MediaMagic::WebP => Self::WebP,
            MediaMagic::IsoBmff => Self::IsoBmff,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentRangeDto {
    pub start: u64,
    pub end_inclusive: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_length: Option<u64>,
}

impl From<ContentRange> for ContentRangeDto {
    fn from(value: ContentRange) -> Self {
        Self {
            start: value.start(),
            end_inclusive: value.end_inclusive(),
            total_length: value.total_length(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadMediaResponseDto {
    pub owner_id: u64,
    pub generation: u64,
    pub artifact_key: String,
    /// Relative path inside the trusted `staged_media_root` (always `"gen-<generation>/<artifactKey>"`).
    pub relative_path: String,
    pub status: u16,
    pub bytes_written: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_range: Option<ContentRangeDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected_magic: Option<MediaMagicDto>,
    pub published_to_file: bool,
}

impl DownloadMediaResponseDto {
    pub fn from_facade(
        owner_id: u64,
        artifact_key: String,
        relative_path: String,
        result: FacadeMediaDownloadResult,
    ) -> Self {
        let published_to_file = matches!(result.media, PublishedMedia::File { .. });
        Self {
            owner_id,
            generation: result.generation,
            artifact_key,
            relative_path,
            status: result.status,
            bytes_written: result.bytes_written,
            content_type: result.content_type,
            content_range: result.content_range.map(ContentRangeDto::from),
            detected_magic: result.detected_magic.map(MediaMagicDto::from),
            published_to_file,
        }
    }
}

// -----------------------------------------------------------------------------
// Projection Helpers (register opaque MediaHandles into BridgeHandleTable)
// -----------------------------------------------------------------------------

pub fn project_master_dto<F>(master: FacadeMasterPayload, mut register: F) -> MasterPayloadDto
where
    F: FnMut(icloud_photos_facade::MediaHandle) -> OpaqueMediaHandleDto,
{
    MasterPayloadDto {
        item_type: master.item_type,
        width: master.width,
        height: master.height,
        size_bytes: master.size_bytes,
        video_compl_size_bytes: master.video_compl_size_bytes,
        original_orientation: master.original_orientation,
        thumb_handle: master.thumb_handle.map(&mut register),
        med_handle: master.med_handle.map(&mut register),
        original_handle: master.original_handle.map(&mut register),
        video_compl_handle: master.video_compl_handle.map(register),
    }
}

pub fn project_photo_item_dto<F>(item: FacadePhotoItem, register: &mut F) -> PhotoItemDto
where
    F: FnMut(icloud_photos_facade::MediaHandle) -> OpaqueMediaHandleDto,
{
    PhotoItemDto {
        id: item.id,
        master_id: item.master_id,
        filename: item.filename,
        asset_date_ms: item.asset_date_ms,
        added_date_ms: item.added_date_ms,
        is_favorite: item.is_favorite,
        is_hidden: item.is_hidden,
        is_deleted: item.is_deleted,
        date_expunged_ms: item.date_expunged_ms,
        duration: item.duration,
        orientation: item.orientation,
        media_type: item.media_type.into(),
        master: item.master.map(|m| project_master_dto(m, &mut *register)),
        record_change_tag: item.record_change_tag,
        faces_metadata: item.faces_metadata.into(),
        location_metadata: item.location_metadata.into(),
    }
}

pub fn project_photo_page_dto<F>(
    owner_id: u64,
    page: FacadePhotoPage,
    mut register: F,
) -> PhotoPageDto
where
    F: FnMut(icloud_photos_facade::MediaHandle) -> OpaqueMediaHandleDto,
{
    PhotoPageDto {
        owner_id,
        generation: page.generation,
        photos: page
            .photos
            .into_iter()
            .map(|p| project_photo_item_dto(p, &mut register))
            .collect(),
        deleted_ids: page.deleted_ids,
        continuation_marker: page.continuation_marker,
        has_more: page.has_more,
        sync_token: page.sync_token,
    }
}

pub fn project_changes_page_dto<F>(
    owner_id: u64,
    page: FacadePhotoChangesPage,
    mut register: F,
) -> PhotoChangesPageDto
where
    F: FnMut(icloud_photos_facade::MediaHandle) -> OpaqueMediaHandleDto,
{
    PhotoChangesPageDto {
        owner_id,
        generation: page.generation,
        photos: page
            .photos
            .into_iter()
            .map(|p| project_photo_item_dto(p, &mut register))
            .collect(),
        deleted_ids: page.deleted_ids,
        sync_token: page.sync_token,
        more_coming: page.more_coming,
    }
}

pub fn project_refresh_urls_dto<F>(
    owner_id: u64,
    result: FacadeRefreshUrlsResult,
    mut register: F,
) -> RefreshUrlsResultDto
where
    F: FnMut(icloud_photos_facade::MediaHandle) -> OpaqueMediaHandleDto,
{
    let mut handles = BTreeMap::new();
    for (master_id, refreshed) in result.handles {
        handles.insert(
            master_id,
            project_refreshed_handles_dto(refreshed, &mut register),
        );
    }
    RefreshUrlsResultDto {
        owner_id,
        generation: result.generation,
        handles,
        record_errors: result
            .record_errors
            .into_iter()
            .map(RecordErrorDto::from)
            .collect(),
    }
}

fn project_refreshed_handles_dto<F>(
    refreshed: FacadeRefreshedMediaHandles,
    register: &mut F,
) -> RefreshedMediaHandlesDto
where
    F: FnMut(icloud_photos_facade::MediaHandle) -> OpaqueMediaHandleDto,
{
    RefreshedMediaHandlesDto {
        thumb_handle: refreshed.thumb_handle.map(&mut *register),
        med_handle: refreshed.med_handle.map(&mut *register),
        original_handle: refreshed.original_handle.map(&mut *register),
        video_compl_handle: refreshed.video_compl_handle.map(&mut *register),
        video_compl_size_bytes: refreshed.video_compl_size_bytes,
    }
}

pub fn project_album_assets_page_dto<F>(
    owner_id: u64,
    page: FacadeAlbumAssetsPage,
    mut register: F,
) -> AlbumAssetsPageDto
where
    F: FnMut(icloud_photos_facade::MediaHandle) -> OpaqueMediaHandleDto,
{
    AlbumAssetsPageDto {
        owner_id,
        generation: page.generation,
        photos: page
            .photos
            .into_iter()
            .map(|p| project_photo_item_dto(p, &mut register))
            .collect(),
        relations: page
            .relations
            .into_iter()
            .map(AlbumRelationDto::from)
            .collect(),
        deleted_ids: page.deleted_ids,
        continuation_marker: page.continuation_marker,
        has_more: page.has_more,
    }
}
