//! Normalized domain models for read-only iCloud Photos CloudKit operations.
//!
//! All types implement privacy-safe `Debug` that redacts filenames, album names,
//! signed URLs, and raw CloudKit identifiers where sensitive. Optional values are
//! preserved as `Option<T>` rather than conflated with zero.

use std::collections::BTreeMap;
use std::fmt;

use crate::config::SignedMediaUrl;
use crate::error::{PhotosError, RecordError};

/// Readiness status of the `PrimarySync` Photos zone (`zones/list`).
#[derive(Clone, Eq, PartialEq)]
pub struct ZoneStatus {
    pub zone_name: String,
    pub sync_token: Option<String>,
}

impl fmt::Debug for ZoneStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZoneStatus")
            .field("zone_name", &self.zone_name)
            .field("has_sync_token", &self.sync_token.is_some())
            .finish()
    }
}

/// Media classification following the verified precedence rules (`CONTRACT.md` §3.2):
/// 1. Video UTI (`movie`, `video`, `mp4`) or `duration > 0` => `Video` (beats `resOriginalVidComplRes`).
/// 2. Still image with paired `resOriginalVidComplRes` => `LivePhoto`.
/// 3. Paired still image => `Image`.
/// 4. Unpaired `CPLAsset` without `duration > 0` => `Unknown` (preserves existing master metadata on merge).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaType {
    Image,
    Video,
    LivePhoto,
    Unknown,
}

impl MediaType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "IMAGE",
            Self::Video => "VIDEO",
            Self::LivePhoto => "LIVE_PHOTO",
            Self::Unknown => "",
        }
    }
}

/// Explicit status for binary metadata fields (`bplist00` / protobuf) deferred in this bounded phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinaryMetadataStatus {
    /// Field was absent or empty on the CloudKit record.
    Absent,
    /// Raw binary field was present on the wire, but bplist/protobuf decoding is explicitly
    /// deferred until maintained parsers are added; no fabricated values are returned.
    DeferredUnparsed,
}

/// Master-derived metadata paired from `CPLMaster`.
///
/// Kept as `Option<MasterPayload>` on [`PhotoItem`] so partial `/records/changes` asset
/// updates (which frequently arrive without their `CPLMaster`) never clobber existing
/// master fields in a caller's database.
#[derive(Clone, Eq, PartialEq)]
pub struct MasterPayload {
    pub item_type: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub size_bytes: Option<u64>,
    pub video_compl_size_bytes: Option<u64>,
    pub original_orientation: Option<u8>,
    pub thumb_url: Option<SignedMediaUrl>,
    pub med_url: Option<SignedMediaUrl>,
    pub original_url: Option<SignedMediaUrl>,
    pub video_compl_url: Option<SignedMediaUrl>,
}

impl fmt::Debug for MasterPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterPayload")
            .field("item_type", &self.item_type)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("size_bytes", &self.size_bytes)
            .field("video_compl_size_bytes", &self.video_compl_size_bytes)
            .field("original_orientation", &self.original_orientation)
            .field("has_thumb_url", &self.thumb_url.is_some())
            .field("has_med_url", &self.med_url.is_some())
            .field("has_original_url", &self.original_url.is_some())
            .field("has_video_compl_url", &self.video_compl_url.is_some())
            .finish()
    }
}

/// Normalized iCloud Photos item keyed by `CPLAsset.recordName` (`id`).
///
/// Multiple `PhotoItem`s may legitimately share the same `master_id`.
/// Orphan `CPLMaster` records are never represented as `PhotoItem`s.
#[derive(Clone, Eq, PartialEq)]
pub struct PhotoItem {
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
    pub master: Option<MasterPayload>,
    pub record_change_tag: Option<String>,
    pub faces_metadata: BinaryMetadataStatus,
    pub location_metadata: BinaryMetadataStatus,
}

impl PhotoItem {
    /// Returns the appropriate signed thumbnail URL enforcing the video/Live Photo safety rule
    /// (`docs/AGENTS.md` §6.7.5c): for `Video` and `LivePhoto`, only `thumb_url` is returned
    /// and never falls back to `med_url`/`original_url` (which may be video container bytes).
    pub fn safe_thumbnail_url(&self) -> Option<&SignedMediaUrl> {
        let master = self.master.as_ref()?;
        match self.media_type {
            MediaType::Video | MediaType::LivePhoto => master.thumb_url.as_ref(),
            MediaType::Image | MediaType::Unknown => {
                master.thumb_url.as_ref().or(master.med_url.as_ref())
            }
        }
    }
}

impl fmt::Debug for PhotoItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhotoItem")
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

/// Paginated library, smart album, or recently-deleted page result.
#[derive(Clone, Eq, PartialEq)]
pub struct PhotoPage {
    pub photos: Vec<PhotoItem>,
    pub deleted_ids: Vec<String>,
    pub continuation_marker: Option<String>,
    pub has_more: bool,
    pub sync_token: Option<String>,
}

impl fmt::Debug for PhotoPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhotoPage")
            .field("photo_count", &self.photos.len())
            .field("deleted_count", &self.deleted_ids.len())
            .field("has_more", &self.has_more)
            .field("has_sync_token", &self.sync_token.is_some())
            .finish()
    }
}

/// Incremental delta response from `/records/changes`.
#[derive(Clone, Eq, PartialEq)]
pub struct PhotoChangesPage {
    pub photos: Vec<PhotoItem>,
    pub deleted_ids: Vec<String>,
    pub sync_token: Option<String>,
    pub more_coming: bool,
}

impl fmt::Debug for PhotoChangesPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhotoChangesPage")
            .field("photo_count", &self.photos.len())
            .field("deleted_count", &self.deleted_ids.len())
            .field("has_sync_token", &self.sync_token.is_some())
            .field("more_coming", &self.more_coming)
            .finish()
    }
}

/// Refreshed signed URLs for a single `CPLMaster` record (`records/lookup`).
#[derive(Clone, Default, Eq, PartialEq)]
pub struct RefreshedUrls {
    pub thumb_url: Option<SignedMediaUrl>,
    pub med_url: Option<SignedMediaUrl>,
    pub original_url: Option<SignedMediaUrl>,
    pub video_compl_url: Option<SignedMediaUrl>,
    pub video_compl_size_bytes: Option<u64>,
}

impl fmt::Debug for RefreshedUrls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshedUrls")
            .field("has_thumb_url", &self.thumb_url.is_some())
            .field("has_med_url", &self.med_url.is_some())
            .field("has_original_url", &self.original_url.is_some())
            .field("has_video_compl_url", &self.video_compl_url.is_some())
            .field("video_compl_size_bytes", &self.video_compl_size_bytes)
            .finish()
    }
}

/// Batch URL refresh response separating valid records from per-record HTTP-200 errors.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct RefreshUrlsResult {
    pub urls: BTreeMap<String, RefreshedUrls>,
    pub record_errors: Vec<RecordError>,
}

impl fmt::Debug for RefreshUrlsResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshUrlsResult")
            .field("url_count", &self.urls.len())
            .field("record_error_count", &self.record_errors.len())
            .finish()
    }
}

/// Album kind from `CPLAlbum.albumType`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlbumKind {
    UserAlbum,
    Folder,
    Other(i64),
}

impl AlbumKind {
    pub const fn from_raw(raw: i64) -> Self {
        match raw {
            0 => Self::UserAlbum,
            3 => Self::Folder,
            other => Self::Other(other),
        }
    }

    pub const fn raw(self) -> i64 {
        match self {
            Self::UserAlbum => 0,
            Self::Folder => 3,
            Self::Other(v) => v,
        }
    }
}

/// Normalized `CPLAlbum` user album or folder.
#[derive(Clone, Eq, PartialEq)]
pub struct PhotoAlbum {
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

impl fmt::Debug for PhotoAlbum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhotoAlbum")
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

/// Normalized `CPLContainerRelation` membership record linking an asset to an album.
#[derive(Clone, Eq, PartialEq)]
pub struct PhotoAlbumRelation {
    pub record_name: String,
    pub album_id: String,
    pub asset_id: String,
    pub position: i64,
    pub is_key_asset: bool,
    pub record_change_tag: Option<String>,
}

impl fmt::Debug for PhotoAlbumRelation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhotoAlbumRelation")
            .field("record_name_len", &self.record_name.len())
            .field("album_id_len", &self.album_id.len())
            .field("asset_id_len", &self.asset_id.len())
            .field("position", &self.position)
            .field("is_key_asset", &self.is_key_asset)
            .finish()
    }
}

/// Paginated album membership page containing paired photos and relation records.
#[derive(Clone, Eq, PartialEq)]
pub struct AlbumAssetsPage {
    pub photos: Vec<PhotoItem>,
    pub relations: Vec<PhotoAlbumRelation>,
    pub deleted_ids: Vec<String>,
    pub continuation_marker: Option<String>,
    pub has_more: bool,
}

impl fmt::Debug for AlbumAssetsPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlbumAssetsPage")
            .field("photo_count", &self.photos.len())
            .field("relation_count", &self.relations.len())
            .field("deleted_count", &self.deleted_ids.len())
            .field("has_more", &self.has_more)
            .finish()
    }
}

/// Supported iCloud Photos smart album views (`CONTRACT.md` Op 11).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SmartAlbum {
    Favorite,
    Video,
    Live,
    Depth,
    Screenshot,
    Panorama,
    Selfie,
    SloMo,
    TimeLapse,
    Animated,
    Hidden,
}

impl SmartAlbum {
    /// Parses a case-insensitive smart album key, rejecting unsupported keys locally.
    pub fn parse(raw: &str) -> Result<Self, PhotosError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "FAVORITE" => Ok(Self::Favorite),
            "VIDEO" => Ok(Self::Video),
            "LIVE" => Ok(Self::Live),
            "DEPTH" => Ok(Self::Depth),
            "SCREENSHOT" => Ok(Self::Screenshot),
            "PANORAMA" => Ok(Self::Panorama),
            "SELFIE" => Ok(Self::Selfie),
            "SLOMO" => Ok(Self::SloMo),
            "TIMELAPSE" => Ok(Self::TimeLapse),
            "ANIMATED" => Ok(Self::Animated),
            "HIDDEN" => Ok(Self::Hidden),
            _ => Err(PhotosError::InvalidInput("unsupported smart album key")),
        }
    }

    pub const fn as_wire_key(self) -> &'static str {
        match self {
            Self::Favorite => "FAVORITE",
            Self::Video => "VIDEO",
            Self::Live => "LIVE",
            Self::Depth => "DEPTH",
            Self::Screenshot => "SCREENSHOT",
            Self::Panorama => "PANORAMA",
            Self::Selfie => "SELFIE",
            Self::SloMo => "SLOMO",
            Self::TimeLapse => "TIMELAPSE",
            Self::Animated => "ANIMATED",
            Self::Hidden => "HIDDEN",
        }
    }
}

/// Bounded ID sweep result from `CPLAssetAndMasterDeletedByExpungedDate`.
#[derive(Clone, Eq, PartialEq)]
pub struct RecentlyDeletedIds {
    pub deleted_ids: Vec<String>,
    pub pages_fetched: usize,
}

impl fmt::Debug for RecentlyDeletedIds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecentlyDeletedIds")
            .field("deleted_count", &self.deleted_ids.len())
            .field("pages_fetched", &self.pages_fetched)
            .finish()
    }
}

/// Hyperion count lookup map (`indexCountID` -> non-negative count).
#[derive(Clone, Default, Eq, PartialEq)]
pub struct LibraryCounts {
    pub counts: BTreeMap<String, u64>,
}

impl fmt::Debug for LibraryCounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LibraryCounts")
            .field("entry_count", &self.counts.len())
            .finish()
    }
}
