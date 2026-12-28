//! Typed, bounded, JNI-facing contract DTOs for the read-only account/Photos facade.
//!
//! Security & privacy invariants:
//! - **Never exports raw cookies, HTTP headers, DSIDs, `ckdatabasews` endpoint URLs, or
//!   signed CDN URLs** across the facade boundary.
//! - Signed CDN media URLs remain inside the facade's generation-bound [`crate::MediaHandleRegistry`]
//!   and are referenced externally only through opaque [`MediaHandle`] values.
//! - No JNI/FFI bindings are implemented in this crate yet; these types define the
//!   bounded Rust contract that a future JNI/UniFFI adapter will marshal.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use bytes::Bytes;
use icloud_auth::{RecoveryReason, SecondFactorChallenge, TrustedPhone};
use icloud_photos::{
    AlbumKind, BinaryMetadataStatus, ByteRange, ContentRange, ExpectedMediaKind,
    MediaDownloadLimits, MediaMagic, MediaSizeClass, MediaType, PhotosLimits, RecordError,
};
use icloud_session::SessionSummary;

use crate::error::FacadeError;

/// Default maximum number of opaque [`MediaHandle`] entries retained in memory per active session.
pub const DEFAULT_MAX_MEDIA_HANDLES: usize = 4_096;

/// Upper bound on configurable `max_media_handles` to keep in-memory handle storage bounded.
pub const MAX_CONFIGURABLE_MEDIA_HANDLES: usize = 32_768;

/// Explicit bounded configuration for [`crate::AccountPhotosFacade`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FacadeLimits {
    pub photos: PhotosLimits,
    pub media: MediaDownloadLimits,
    pub max_media_handles: usize,
}

impl Default for FacadeLimits {
    fn default() -> Self {
        Self {
            photos: PhotosLimits::default(),
            media: MediaDownloadLimits::default(),
            max_media_handles: DEFAULT_MAX_MEDIA_HANDLES,
        }
    }
}

impl FacadeLimits {
    pub fn validate(&self) -> Result<(), FacadeError> {
        self.photos.validate()?;
        self.media.validate()?;
        if self.max_media_handles == 0 || self.max_media_handles > MAX_CONFIGURABLE_MEDIA_HANDLES {
            return Err(FacadeError::InvalidInput(
                "max_media_handles must be within 1..=32768",
            ));
        }
        Ok(())
    }
}

/// UI/JNI-safe session readiness snapshot.
///
/// Deliberately excludes cookies, headers, DSID, tokens, and raw service URLs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FacadeSessionStatus {
    pub summary: SessionSummary,
    pub auth_in_progress: bool,
}

/// Masked trusted phone entry safe for UI/JNI presentation.
#[derive(Clone, Eq, PartialEq)]
pub struct FacadeTrustedPhone {
    pub id: u32,
    pub masked_number: String,
    pub push_mode: Option<String>,
}

impl From<TrustedPhone> for FacadeTrustedPhone {
    fn from(value: TrustedPhone) -> Self {
        Self {
            id: value.id,
            masked_number: value.masked_number,
            push_mode: value.push_mode,
        }
    }
}

impl fmt::Debug for FacadeTrustedPhone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FacadeTrustedPhone")
            .field("id", &self.id)
            .field("masked_number", &"[REDACTED]")
            .field("push_mode", &self.push_mode)
            .finish()
    }
}

/// Non-secret 2FA challenge metadata safe for UI/JNI presentation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FacadeSecondFactorChallenge {
    pub sms_only: bool,
    pub trusted_phones: Vec<FacadeTrustedPhone>,
}

impl From<SecondFactorChallenge> for FacadeSecondFactorChallenge {
    fn from(value: SecondFactorChallenge) -> Self {
        Self {
            sms_only: value.sms_only,
            trusted_phones: value
                .trusted_phones
                .into_iter()
                .map(FacadeTrustedPhone::from)
                .collect(),
        }
    }
}

/// Opaque identifier binding a pending 2FA/SMS sign-in attempt across async/UI/JNI callbacks.
///
/// Prevents a stale 2FA or SMS callback from an earlier attempt from driving or committing
/// against a newer sign-in attempt, logout, or account switch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct AuthAttemptId(u64);

impl AuthAttemptId {
    pub(crate) const fn new(id: u64) -> Self {
        Self(id)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Typed authentication transition outcome returned across the facade boundary.
///
/// Unlike [`icloud_auth::AuthOutcome`], this type never exposes [`icloud_session::SessionSeed`],
/// cookies, DSIDs, or raw service endpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignInOutcome {
    SecondFactorRequired {
        attempt_id: AuthAttemptId,
        challenge: FacadeSecondFactorChallenge,
    },
    Authenticated(FacadeSessionStatus),
    RecoveryRequired(RecoveryReason),
}

/// Media variant associated with an opaque [`MediaHandle`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum MediaVariant {
    Thumbnail,
    Medium,
    Original,
    VideoComplement,
}

/// Opaque, generation-bound handle referencing a validated signed CDN media URL held inside
/// the facade.
///
/// Contains no URL, token, cookie, header, or DSID, and becomes invalid immediately upon
/// logout, revocation, or account switch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct MediaHandle {
    generation: u64,
    token_id: u64,
    variant: MediaVariant,
}

impl MediaHandle {
    pub(crate) const fn new(generation: u64, token_id: u64, variant: MediaVariant) -> Self {
        Self {
            generation,
            token_id,
            variant,
        }
    }

    pub const fn generation(self) -> u64 {
        self.generation
    }

    pub const fn token_id(self) -> u64 {
        self.token_id
    }

    pub const fn variant(self) -> MediaVariant {
        self.variant
    }
}

/// Master-derived metadata projected without raw signed URLs.
#[derive(Clone, Eq, PartialEq)]
pub struct FacadeMasterPayload {
    pub item_type: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub size_bytes: Option<u64>,
    pub video_compl_size_bytes: Option<u64>,
    pub original_orientation: Option<u8>,
    pub thumb_handle: Option<MediaHandle>,
    pub med_handle: Option<MediaHandle>,
    pub original_handle: Option<MediaHandle>,
    pub video_compl_handle: Option<MediaHandle>,
}

impl fmt::Debug for FacadeMasterPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FacadeMasterPayload")
            .field("item_type", &self.item_type)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("size_bytes", &self.size_bytes)
            .field("video_compl_size_bytes", &self.video_compl_size_bytes)
            .field("original_orientation", &self.original_orientation)
            .field("thumb_handle", &self.thumb_handle)
            .field("med_handle", &self.med_handle)
            .field("original_handle", &self.original_handle)
            .field("video_compl_handle", &self.video_compl_handle)
            .finish()
    }
}

/// JNI-safe normalized photo item keyed by `CPLAsset.recordName`, using opaque [`MediaHandle`]s.
#[derive(Clone, Eq, PartialEq)]
pub struct FacadePhotoItem {
    pub id: String,
    pub master_id: Option<String>,
    pub filename: String,
    pub asset_date_ms: Option<i64>,
    pub added_date_ms: Option<i64>,
    pub is_favorite: bool,
    pub is_hidden: bool,
    pub is_deleted: bool,
    pub date_expunged_ms: Option<i64>,
    pub duration: Option<i64>,
    pub orientation: Option<u8>,
    pub media_type: MediaType,
    pub master: Option<FacadeMasterPayload>,
    pub record_change_tag: Option<String>,
    pub faces_metadata: BinaryMetadataStatus,
    pub location_metadata: BinaryMetadataStatus,
}

impl FacadePhotoItem {
    /// Returns the safe thumbnail handle enforcing the Video/LivePhoto rule: for `Video`
    /// and `LivePhoto`, only `thumb_handle` is returned and never falls back to `med_handle`.
    pub fn safe_thumbnail_handle(&self) -> Option<MediaHandle> {
        let master = self.master.as_ref()?;
        match self.media_type {
            MediaType::Video | MediaType::LivePhoto => master.thumb_handle,
            MediaType::Image | MediaType::Unknown => master.thumb_handle.or(master.med_handle),
        }
    }
}

impl fmt::Debug for FacadePhotoItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FacadePhotoItem")
            .field("id_len", &self.id.len())
            .field("has_master_id", &self.master_id.is_some())
            .field("filename", &"[REDACTED]")
            .field("asset_date_ms", &self.asset_date_ms)
            .field("added_date_ms", &self.added_date_ms)
            .field("is_favorite", &self.is_favorite)
            .field("is_hidden", &self.is_hidden)
            .field("is_deleted", &self.is_deleted)
            .field("date_expunged_ms", &self.date_expunged_ms)
            .field("duration", &self.duration)
            .field("orientation", &self.orientation)
            .field("media_type", &self.media_type)
            .field("master", &self.master)
            .field("faces_metadata", &self.faces_metadata)
            .field("location_metadata", &self.location_metadata)
            .finish()
    }
}

/// Paginated library, smart album, or recently-deleted page projected for JNI-safe callers.
#[derive(Clone, Eq, PartialEq)]
pub struct FacadePhotoPage {
    pub generation: u64,
    pub photos: Vec<FacadePhotoItem>,
    pub deleted_ids: Vec<String>,
    pub continuation_marker: Option<String>,
    pub has_more: bool,
    pub sync_token: Option<String>,
}

impl fmt::Debug for FacadePhotoPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FacadePhotoPage")
            .field("generation", &self.generation)
            .field("photo_count", &self.photos.len())
            .field("deleted_count", &self.deleted_ids.len())
            .field("has_more", &self.has_more)
            .field("has_sync_token", &self.sync_token.is_some())
            .finish()
    }
}

/// Incremental delta page projected for JNI-safe callers.
#[derive(Clone, Eq, PartialEq)]
pub struct FacadePhotoChangesPage {
    pub generation: u64,
    pub photos: Vec<FacadePhotoItem>,
    pub deleted_ids: Vec<String>,
    pub sync_token: Option<String>,
    pub more_coming: bool,
}

impl fmt::Debug for FacadePhotoChangesPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FacadePhotoChangesPage")
            .field("generation", &self.generation)
            .field("photo_count", &self.photos.len())
            .field("deleted_count", &self.deleted_ids.len())
            .field("has_sync_token", &self.sync_token.is_some())
            .field("more_coming", &self.more_coming)
            .finish()
    }
}

/// Refreshed opaque media handles for a single `CPLMaster` record.
#[derive(Clone, Default, Debug, Eq, PartialEq)]
pub struct FacadeRefreshedMediaHandles {
    pub thumb_handle: Option<MediaHandle>,
    pub med_handle: Option<MediaHandle>,
    pub original_handle: Option<MediaHandle>,
    pub video_compl_handle: Option<MediaHandle>,
    pub video_compl_size_bytes: Option<u64>,
}

/// Batch media-handle refresh response separating valid handles from per-record errors.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct FacadeRefreshUrlsResult {
    pub generation: u64,
    pub handles: BTreeMap<String, FacadeRefreshedMediaHandles>,
    pub record_errors: Vec<RecordError>,
}

impl fmt::Debug for FacadeRefreshUrlsResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FacadeRefreshUrlsResult")
            .field("generation", &self.generation)
            .field("handle_count", &self.handles.len())
            .field("record_error_count", &self.record_errors.len())
            .finish()
    }
}

/// Normalized user album or folder projected for JNI-safe callers.
#[derive(Clone, Eq, PartialEq)]
pub struct FacadeAlbum {
    pub id: String,
    pub name: String,
    pub kind: AlbumKind,
    pub parent_id: Option<String>,
    pub position: i64,
    pub sort_type: Option<i64>,
    pub sort_ascending: bool,
    pub imported_by_bundle: Option<String>,
    pub record_change_tag: Option<String>,
}

impl fmt::Debug for FacadeAlbum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FacadeAlbum")
            .field("id_len", &self.id.len())
            .field("name", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("has_parent_id", &self.parent_id.is_some())
            .field("position", &self.position)
            .field("sort_type", &self.sort_type)
            .field("sort_ascending", &self.sort_ascending)
            .finish()
    }
}

/// Normalized album membership relation projected for JNI-safe callers.
#[derive(Clone, Eq, PartialEq)]
pub struct FacadeAlbumRelation {
    pub record_name: String,
    pub album_id: String,
    pub asset_id: String,
    pub position: i64,
    pub is_key_asset: bool,
    pub record_change_tag: Option<String>,
}

impl fmt::Debug for FacadeAlbumRelation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FacadeAlbumRelation")
            .field("record_name_len", &self.record_name.len())
            .field("album_id_len", &self.album_id.len())
            .field("asset_id_len", &self.asset_id.len())
            .field("position", &self.position)
            .field("is_key_asset", &self.is_key_asset)
            .finish()
    }
}

/// Paginated album membership response projected for JNI-safe callers.
#[derive(Clone, Eq, PartialEq)]
pub struct FacadeAlbumAssetsPage {
    pub generation: u64,
    pub photos: Vec<FacadePhotoItem>,
    pub relations: Vec<FacadeAlbumRelation>,
    pub deleted_ids: Vec<String>,
    pub continuation_marker: Option<String>,
    pub has_more: bool,
}

impl fmt::Debug for FacadeAlbumAssetsPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FacadeAlbumAssetsPage")
            .field("generation", &self.generation)
            .field("photo_count", &self.photos.len())
            .field("relation_count", &self.relations.len())
            .field("deleted_count", &self.deleted_ids.len())
            .field("has_more", &self.has_more)
            .finish()
    }
}

/// Request to download a signed CDN media resource identified by an opaque [`MediaHandle`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FacadeMediaDownloadRequest {
    pub handle: MediaHandle,
    pub size_class: MediaSizeClass,
    pub expected_kind: ExpectedMediaKind,
    pub range: Option<ByteRange>,
    pub max_bytes_override: Option<u64>,
}

/// Concrete, bounded, non-reentrant destination contract for [`crate::AccountPhotosFacade::download_media`].
///
/// The public facade intentionally does **not** accept arbitrary caller-supplied `MediaSink`
/// callbacks under `SessionHandle`'s publication gate (which could perform blocking/network I/O
/// or re-enter `SessionHandle` transitions).
///
/// - [`Self::InMemory`] stages bytes in memory up to [`MediaDownloadLimits`] and publishes
///   [`PublishedMedia::Bytes`] synchronously under a scoped `PublishPermit`.
/// - [`Self::StagedFile`] streams into `temp_path` *without* holding `PublishPermit`, flushes
///   and syncs the staged file before acquiring `PublishPermit`, and executes only an atomic
///   local `rename(temp_path, final_path)` under the permit. On any error, cancellation, or
///   binding invalidation, `temp_path` is removed in cleanup.
///
/// # Post-Logout Cleanup Boundary
/// A file whose atomic publication completed strictly *before* a subsequent `logout()` or
/// account switch is not retroactively deleted by `download_media` (completed network transfers
/// and atomic renames are irreversible); generation-scoped cleanup of previously published
/// artifacts is owned by the platform/Android integration layer using
/// [`FacadeMediaDownloadResult::generation`].
#[derive(Clone, Eq, PartialEq)]
pub enum BoundedMediaDestination {
    InMemory,
    StagedFile {
        temp_path: PathBuf,
        final_path: PathBuf,
    },
}

impl fmt::Debug for BoundedMediaDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InMemory => f.write_str("BoundedMediaDestination::InMemory"),
            Self::StagedFile { .. } => {
                f.write_str("BoundedMediaDestination::StagedFile([REDACTED])")
            }
        }
    }
}

/// Published output of a bounded media download.
#[derive(Clone, Eq, PartialEq)]
pub enum PublishedMedia {
    Bytes(Bytes),
    File { path: PathBuf },
}

impl fmt::Debug for PublishedMedia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(b) => f
                .debug_struct("PublishedMedia::Bytes")
                .field("len", &b.len())
                .finish(),
            Self::File { .. } => f.write_str("PublishedMedia::File([REDACTED])"),
        }
    }
}

/// Committed media download metadata returned alongside [`PublishedMedia`].
///
/// `generation` identifies the exact session generation that committed this artifact so the
/// platform integration layer can perform generation-scoped cleanup on subsequent logout or
/// account switch.
#[derive(Debug, Eq, PartialEq)]
pub struct FacadeMediaDownloadResult {
    pub generation: u64,
    pub media: PublishedMedia,
    pub status: u16,
    pub bytes_written: u64,
    pub content_type: Option<String>,
    pub content_range: Option<ContentRange>,
    pub detected_magic: Option<MediaMagic>,
}
