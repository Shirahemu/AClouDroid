//! CloudKit JSON response parsing, record pairing, checked numeric conversion,
//! and bounded cursor/token loop tracking.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use crate::config::{PRIMARY_SYNC_ZONE, PaginationLimits, SignedMediaUrl};
use crate::error::{CloudKitServerErrorCode, PhotosError, RecordError};
use crate::json::{JsonValue, parse_bytes};
use crate::model::{
    AlbumAssetsPage, AlbumKind, BinaryMetadataStatus, LibraryCounts, MasterPayload, MediaType,
    PhotoAlbum, PhotoAlbumRelation, PhotoChangesPage, PhotoItem, PhotoPage, RefreshUrlsResult,
    RefreshedUrls, ZoneStatus,
};

const ROOT_FOLDER_RECORD_NAME: &str = "----Root-Folder----";
const PROJECT_ROOT_FOLDER_RECORD_NAME: &str = "----Project-Root-Folder----";

/// Bounded continuation-cursor tracker that detects both immediate repeats (`A -> A`)
/// and multi-hop cycles (`A -> B -> A`), as well as exceeding `max_pages`.
///
/// `Debug` redacts raw continuation tokens and reports only cursor counts.
pub struct CursorTracker {
    limits: PaginationLimits,
    pages_fetched: usize,
    seen_cursors: HashSet<String>,
}

impl fmt::Debug for CursorTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CursorTracker")
            .field("limits", &self.limits)
            .field("pages_fetched", &self.pages_fetched)
            .field("seen_cursor_count", &self.seen_cursors.len())
            .finish()
    }
}

impl CursorTracker {
    pub fn new(limits: PaginationLimits) -> Result<Self, PhotosError> {
        limits.validate()?;
        Ok(Self {
            limits,
            pages_fetched: 0,
            seen_cursors: HashSet::new(),
        })
    }

    /// Registers an initial caller-supplied cursor before the first request, if any.
    pub fn seed_cursor(&mut self, cursor: &str) -> Result<(), PhotosError> {
        if !cursor.is_empty() {
            self.seen_cursors.insert(cursor.to_owned());
        }
        Ok(())
    }

    /// Records a completed page and validates the next continuation cursor (if present).
    /// Returns `Ok(Some(next_cursor))` to continue, `Ok(None)` when pagination is complete,
    /// or `Err(PaginationLoop | PageLimitExceeded)` on violation.
    pub fn advance(&mut self, next_cursor: Option<&str>) -> Result<Option<String>, PhotosError> {
        self.pages_fetched = self
            .pages_fetched
            .checked_add(1)
            .ok_or(PhotosError::PageLimitExceeded)?;

        let Some(cursor) = next_cursor.filter(|s| !s.is_empty()) else {
            return Ok(None);
        };

        if self.seen_cursors.contains(cursor) {
            return Err(PhotosError::PaginationLoop);
        }
        if self.pages_fetched >= self.limits.max_pages {
            return Err(PhotosError::PageLimitExceeded);
        }
        if self.seen_cursors.len() >= self.limits.max_tracked_cursors {
            return Err(PhotosError::PageLimitExceeded);
        }
        self.seen_cursors.insert(cursor.to_owned());
        Ok(Some(cursor.to_owned()))
    }

    pub const fn pages_fetched(&self) -> usize {
        self.pages_fetched
    }
}

/// Checks whether a `/records/changes` delta step stalled (`more_coming == true` with an
/// unchanged non-empty `sync_token`).
pub fn check_delta_progress(
    previous_sync_token: Option<&str>,
    next_sync_token: Option<&str>,
    more_coming: bool,
) -> Result<(), PhotosError> {
    if more_coming {
        if let (Some(prev), Some(next)) = (previous_sync_token, next_sync_token) {
            if !prev.is_empty() && prev == next {
                return Err(PhotosError::PaginationLoop);
            }
        }
    }
    Ok(())
}

/// Classifies a non-2xx CloudKit HTTP response using status code and optional structured
/// `serverErrorCode` without leaking raw Apple response text.
pub fn classify_cloudkit_http_error(
    status: u16,
    body: &[u8],
    retry_after_secs: Option<u64>,
    had_cursor_or_token: bool,
) -> PhotosError {
    let server_code = parse_bytes(body).ok().and_then(|v| {
        v.get("serverErrorCode")
            .and_then(JsonValue::as_str)
            .map(CloudKitServerErrorCode::parse)
    });

    if let Some(CloudKitServerErrorCode::Conflict) = server_code {
        return PhotosError::Conflict {
            http_status: status,
        };
    }
    if let Some(CloudKitServerErrorCode::QuotaExceeded) = server_code {
        return PhotosError::QuotaExceeded {
            http_status: status,
        };
    }

    match status {
        401 | 421 => PhotosError::AuthExpired {
            http_status: status,
        },
        404 => PhotosError::NotFound {
            http_status: status,
        },
        408 | 504 => PhotosError::HttpTimeout {
            http_status: status,
        },
        429 => PhotosError::RateLimited {
            http_status: status,
            retry_after_secs,
        },
        507 => PhotosError::QuotaExceeded {
            http_status: status,
        },
        400 => {
            let reset_cursor = had_cursor_or_token
                || matches!(
                    server_code,
                    Some(
                        CloudKitServerErrorCode::BadRequest
                            | CloudKitServerErrorCode::ChangeTokenExpired
                    )
                );
            PhotosError::BadRequest {
                http_status: status,
                server_error_code: server_code,
                reset_cursor,
            }
        }
        _ => PhotosError::HttpStatus {
            http_status: status,
            server_error_code: server_code,
        },
    }
}

/// Parses a `zones/list` HTTP 200 JSON body and verifies `PrimarySync` presence.
pub fn parse_zones_list(body: &[u8]) -> Result<ZoneStatus, PhotosError> {
    let root = parse_bytes(body).map_err(|_| PhotosError::Parse)?;
    let zones = root
        .get("zones")
        .and_then(JsonValue::as_array)
        .ok_or(PhotosError::Parse)?;

    for zone in zones {
        let zone_name = zone
            .get("zoneID")
            .and_then(|z| z.get("zoneName"))
            .and_then(JsonValue::as_str);
        if zone_name == Some(PRIMARY_SYNC_ZONE) {
            let sync_token = non_empty_str(zone.get("syncToken").and_then(JsonValue::as_str));
            return Ok(ZoneStatus {
                zone_name: PRIMARY_SYNC_ZONE.to_owned(),
                sync_token,
            });
        }
    }

    Err(PhotosError::ZoneMissing)
}

/// Parses a `records/query` response into a [`PhotoPage`].
pub fn parse_photo_page(
    body: &[u8],
    include_soft_deleted: bool,
    max_records: usize,
) -> Result<PhotoPage, PhotosError> {
    let root = parse_bytes(body).map_err(|_| PhotosError::Parse)?;
    let records = extract_records_array(&root, max_records)?;
    let (photos, deleted_ids) = parse_photo_records(records, include_soft_deleted)?;
    let continuation_marker =
        non_empty_str(root.get("continuationMarker").and_then(JsonValue::as_str));
    let has_more = continuation_marker.is_some();
    let sync_token = non_empty_str(root.get("syncToken").and_then(JsonValue::as_str));

    Ok(PhotoPage {
        photos,
        deleted_ids,
        continuation_marker,
        has_more,
        sync_token,
    })
}

/// Parses a `records/changes` response into a [`PhotoChangesPage`].
pub fn parse_photo_changes(
    body: &[u8],
    max_records: usize,
) -> Result<PhotoChangesPage, PhotosError> {
    let root = parse_bytes(body).map_err(|_| PhotosError::Parse)?;
    let records = extract_records_array(&root, max_records)?;
    let (photos, deleted_ids) = parse_photo_records(records, false)?;
    let sync_token = non_empty_str(root.get("syncToken").and_then(JsonValue::as_str));
    let more_coming = root
        .get("moreComing")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    Ok(PhotoChangesPage {
        photos,
        deleted_ids,
        sync_token,
        more_coming,
    })
}

/// Parses a `records/lookup` URL refresh response, separating per-record `serverErrorCode`
/// failures from valid `CPLMaster` signed URL entries.
pub fn parse_refresh_urls(
    body: &[u8],
    max_records: usize,
) -> Result<RefreshUrlsResult, PhotosError> {
    let root = parse_bytes(body).map_err(|_| PhotosError::Parse)?;
    let records = extract_records_array(&root, max_records)?;

    let mut urls = BTreeMap::new();
    let mut record_errors = Vec::new();

    for rec in records {
        let Some(record_name) = non_empty_str(rec.get("recordName").and_then(JsonValue::as_str))
        else {
            continue;
        };

        if let Some(err_code_str) =
            non_empty_str(rec.get("serverErrorCode").and_then(JsonValue::as_str))
        {
            record_errors.push(RecordError {
                record_name,
                server_error_code: CloudKitServerErrorCode::parse(&err_code_str),
            });
            continue;
        }

        let fields = rec.get("fields").and_then(JsonValue::as_object);
        let thumb = field_resource(fields, "resJPEGThumbRes")?;
        let med = field_resource(fields, "resJPEGMedRes")?;
        let orig = field_resource(fields, "resOriginalRes")?;
        let vid_compl = field_resource(fields, "resOriginalVidComplRes")?;

        urls.insert(
            record_name,
            RefreshedUrls {
                thumb_url: thumb.url,
                med_url: med.url,
                original_url: orig.url,
                video_compl_url: vid_compl.url,
                video_compl_size_bytes: vid_compl.size_bytes,
            },
        );
    }

    Ok(RefreshUrlsResult {
        urls,
        record_errors,
    })
}

/// Parses a single `CPLAlbumByPositionLive` page, returning parsed albums plus the optional
/// continuation marker.
pub fn parse_albums_page(
    body: &[u8],
    max_records: usize,
) -> Result<(Vec<PhotoAlbum>, Option<String>), PhotosError> {
    let root = parse_bytes(body).map_err(|_| PhotosError::Parse)?;
    let records = extract_records_array(&root, max_records)?;
    let continuation_marker =
        non_empty_str(root.get("continuationMarker").and_then(JsonValue::as_str));

    let mut albums = Vec::new();
    for rec in records {
        if rec
            .get("deleted")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        if rec.get("recordType").and_then(JsonValue::as_str) != Some("CPLAlbum") {
            continue;
        }
        if let Some(album) = parse_album_record(rec) {
            albums.push(album);
        }
    }

    Ok((albums, continuation_marker))
}

/// Deduplicates and sorts albums by `(position ASC, name ASC)` matching `CONTRACT.md` Op 9.
pub fn finalize_albums(raw_albums: Vec<PhotoAlbum>) -> Vec<PhotoAlbum> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw_albums.len());
    for album in raw_albums {
        if seen.insert(album.id.clone()) {
            out.push(album);
        }
    }
    out.sort_by(|a, b| {
        a.position
            .cmp(&b.position)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// Parses a `CPLContainerRelationLiveByAssetDate` triplet page (`CPLContainerRelation` +
/// `CPLAsset` + `CPLMaster`).
pub fn parse_album_assets_page(
    body: &[u8],
    max_records: usize,
) -> Result<AlbumAssetsPage, PhotosError> {
    let root = parse_bytes(body).map_err(|_| PhotosError::Parse)?;
    let records = extract_records_array(&root, max_records)?;
    let (photos, deleted_ids) = parse_photo_records(records, false)?;

    let mut relations = Vec::new();
    for rec in records {
        if rec
            .get("deleted")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        if rec.get("recordType").and_then(JsonValue::as_str) != Some("CPLContainerRelation") {
            continue;
        }
        if let Some(rel) = parse_relation_record(rec) {
            relations.push(rel);
        }
    }

    let continuation_marker =
        non_empty_str(root.get("continuationMarker").and_then(JsonValue::as_str));
    let has_more = continuation_marker.is_some();

    Ok(AlbumAssetsPage {
        photos,
        relations,
        deleted_ids,
        continuation_marker,
        has_more,
    })
}

/// Parses a single page of recently-deleted IDs (`FetchRecentlyDeleted` sweep) returning
/// `(ids, continuation_marker)`.
pub fn parse_recently_deleted_ids_page(
    body: &[u8],
    max_records: usize,
) -> Result<(Vec<String>, Option<String>), PhotosError> {
    let root = parse_bytes(body).map_err(|_| PhotosError::Parse)?;
    let records = extract_records_array(&root, max_records)?;
    let continuation_marker =
        non_empty_str(root.get("continuationMarker").and_then(JsonValue::as_str));

    let mut ids = Vec::new();
    for rec in records {
        if let Some(name) = non_empty_str(rec.get("recordName").and_then(JsonValue::as_str)) {
            ids.push(name);
        }
        let fields = rec.get("fields").and_then(JsonValue::as_object);
        if let Some(master_ref) = field_master_ref(fields, "masterRef") {
            ids.push(master_ref);
        }
    }

    Ok((ids, continuation_marker))
}

/// Parses a `HyperionIndexCountLookup` response (either `batch[].records[]` or top-level
/// `records[]`) into [`LibraryCounts`].
pub fn parse_hyperion_counts(
    body: &[u8],
    max_records: usize,
) -> Result<LibraryCounts, PhotosError> {
    let root = parse_bytes(body).map_err(|_| PhotosError::Parse)?;
    let mut counts = BTreeMap::new();
    let mut total_seen: usize = 0;

    if let Some(batch) = root.get("batch").and_then(JsonValue::as_array) {
        for entry in batch {
            if let Some(records) = entry.get("records").and_then(JsonValue::as_array) {
                for rec in records {
                    total_seen = total_seen.checked_add(1).ok_or(PhotosError::Parse)?;
                    if total_seen > max_records {
                        return Err(PhotosError::Parse);
                    }
                    extract_count_record(rec, &mut counts)?;
                }
            }
        }
        return Ok(LibraryCounts { counts });
    }

    if let Some(records) = root.get("records").and_then(JsonValue::as_array) {
        if records.len() > max_records {
            return Err(PhotosError::Parse);
        }
        for rec in records {
            extract_count_record(rec, &mut counts)?;
        }
        return Ok(LibraryCounts { counts });
    }

    Err(PhotosError::Parse)
}

fn extract_count_record(
    rec: &JsonValue,
    counts: &mut BTreeMap<String, u64>,
) -> Result<(), PhotosError> {
    let fields = rec.get("fields").and_then(JsonValue::as_object);
    let key = field_string(fields, "indexCountID")
        .or_else(|| non_empty_str(rec.get("recordName").and_then(JsonValue::as_str)));
    let raw_count = field_i64(fields, "itemCount");
    if let (Some(k), Some(v)) = (key, raw_count) {
        let count = u64::try_from(v).map_err(|_| PhotosError::Parse)?;
        counts.insert(k, count);
    }
    Ok(())
}

/// Decodes a CloudKit Base64-encoded UTF-8 string (`filenameEnc`, `albumNameEnc`, etc.),
/// falling back to `fallback` when empty, or to raw string if Base64 decode fails,
/// matching `go-core/photos.go:decodeFilename`.
pub fn decode_base64_field(encoded: Option<&str>, fallback: &str) -> String {
    let Some(raw) = encoded.filter(|s| !s.is_empty()) else {
        return fallback.to_owned();
    };
    match BASE64_STANDARD.decode(raw) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => raw.to_owned(),
    }
}

fn extract_records_array(
    root: &JsonValue,
    max_records: usize,
) -> Result<&[JsonValue], PhotosError> {
    let Some(records_val) = root.get("records") else {
        return Ok(&[]);
    };
    let records = records_val.as_array().ok_or(PhotosError::Parse)?;
    if records.len() > max_records {
        return Err(PhotosError::Parse);
    }
    Ok(records)
}

struct ParsedMaster {
    filename: String,
    payload: MasterPayload,
}

fn parse_photo_records(
    records: &[JsonValue],
    include_soft_deleted: bool,
) -> Result<(Vec<PhotoItem>, Vec<String>), PhotosError> {
    let mut masters: HashMap<String, ParsedMaster> = HashMap::new();
    let mut assets: Vec<&JsonValue> = Vec::new();
    let mut deleted_ids: Vec<String> = Vec::new();
    let mut deleted_seen: HashSet<String> = HashSet::new();

    for rec in records {
        let fields = rec.get("fields").and_then(JsonValue::as_object);
        let is_tombstone = rec
            .get("deleted")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let is_expunged = field_i64(fields, "isExpunged") == Some(1);
        let is_soft_deleted = field_i64(fields, "isDeleted") == Some(1);

        if is_tombstone || is_expunged || (!include_soft_deleted && is_soft_deleted) {
            if let Some(name) = non_empty_str(rec.get("recordName").and_then(JsonValue::as_str)) {
                push_unique(&mut deleted_ids, &mut deleted_seen, name);
            }
            if let Some(master_ref) = field_master_ref(fields, "masterRef") {
                push_unique(&mut deleted_ids, &mut deleted_seen, master_ref);
            }
            continue;
        }

        match rec.get("recordType").and_then(JsonValue::as_str) {
            Some("CPLMaster") => {
                let Some(record_name) =
                    non_empty_str(rec.get("recordName").and_then(JsonValue::as_str))
                else {
                    continue;
                };
                let item_type = field_string(fields, "itemType");
                let filename = decode_base64_field(
                    field_string(fields, "filenameEnc").as_deref(),
                    &record_name,
                );

                let thumb = field_resource(fields, "resJPEGThumbRes")?;
                let med = field_resource(fields, "resJPEGMedRes")?;
                let orig = field_resource(fields, "resOriginalRes")?;
                let vid_compl = field_resource(fields, "resOriginalVidComplRes")?;

                let orig_w = field_positive_u32(fields, "resOriginalWidth");
                let orig_h = field_positive_u32(fields, "resOriginalHeight");
                let (width, height) = if orig_w.is_some() {
                    (orig_w, orig_h)
                } else {
                    (
                        field_positive_u32(fields, "resJPEGMedWidth"),
                        field_positive_u32(fields, "resJPEGMedHeight"),
                    )
                };

                let size_bytes = orig.size_bytes.or(med.size_bytes);
                let original_orientation = field_orientation(fields, "originalOrientation");

                masters.insert(
                    record_name,
                    ParsedMaster {
                        filename,
                        payload: MasterPayload {
                            item_type,
                            width,
                            height,
                            size_bytes,
                            video_compl_size_bytes: vid_compl.size_bytes,
                            original_orientation,
                            thumb_url: thumb.url,
                            med_url: med.url,
                            original_url: orig.url,
                            video_compl_url: vid_compl.url,
                        },
                    },
                );
            }
            Some("CPLAsset") => {
                assets.push(rec);
            }
            _ => {
                // Unknown record types (e.g. CPLContainerRelation in album triplet queries)
                // are ignored here.
            }
        }
    }

    let mut photos: Vec<PhotoItem> = Vec::with_capacity(assets.len());
    let mut seen_asset_ids: HashSet<String> = HashSet::with_capacity(assets.len());

    for asset in assets {
        let Some(asset_id) = non_empty_str(asset.get("recordName").and_then(JsonValue::as_str))
        else {
            continue;
        };
        if !seen_asset_ids.insert(asset_id.clone()) {
            // Deduplicate identical asset IDs within a single page (first-seen wins).
            continue;
        }

        let fields = asset.get("fields").and_then(JsonValue::as_object);
        let master_id = field_master_ref(fields, "masterRef");

        let raw_asset_date = field_i64(fields, "assetDate").filter(|&v| v != 0);
        let raw_added_date = field_i64(fields, "addedDate").filter(|&v| v != 0);
        let asset_date_ms = raw_asset_date.or(raw_added_date);
        let added_date_ms = raw_added_date;

        let is_favorite = field_bool(fields, "isFavorite");
        let is_hidden = field_bool(fields, "isHidden");
        let is_deleted = field_i64(fields, "isDeleted") == Some(1);
        let date_expunged_ms = field_i64(fields, "dateExpunged").filter(|&v| v != 0);
        let duration = field_i64(fields, "duration").filter(|&v| v > 0);
        let orientation = field_orientation(fields, "orientation");
        let record_change_tag =
            non_empty_str(asset.get("recordChangeTag").and_then(JsonValue::as_str));

        let faces_metadata = if field_string(fields, "faces").is_some() {
            BinaryMetadataStatus::DeferredUnparsed
        } else {
            BinaryMetadataStatus::Absent
        };
        let location_metadata = if field_string(fields, "locationEnc").is_some() {
            BinaryMetadataStatus::DeferredUnparsed
        } else {
            BinaryMetadataStatus::Absent
        };

        let paired_master = master_id.as_deref().and_then(|mid| masters.get(mid));

        let (filename, media_type, master_payload) = match paired_master {
            Some(m) => {
                let media_type = classify_media_type(
                    m.payload.item_type.as_deref(),
                    duration.unwrap_or(0),
                    m.payload.video_compl_url.is_some(),
                );
                (m.filename.clone(), media_type, Some(m.payload.clone()))
            }
            None => {
                let media_type = if duration.unwrap_or(0) > 0 {
                    MediaType::Video
                } else {
                    MediaType::Unknown
                };
                (asset_id.clone(), media_type, None)
            }
        };

        photos.push(PhotoItem {
            id: asset_id,
            master_id,
            filename,
            asset_date_ms,
            added_date_ms,
            is_favorite,
            is_hidden,
            is_deleted,
            date_expunged_ms,
            duration,
            orientation,
            media_type,
            master: master_payload,
            record_change_tag,
            faces_metadata,
            location_metadata,
        });
    }

    // Hard invariant: orphan CPLMaster records with no matching CPLAsset in this batch are
    // dropped and never fabricated into PhotoItems.
    Ok((photos, deleted_ids))
}

fn classify_media_type(item_type: Option<&str>, duration: i64, has_video_compl: bool) -> MediaType {
    let lower = item_type.unwrap_or("").to_ascii_lowercase();
    if lower.contains("movie") || lower.contains("video") || lower.contains("mp4") || duration > 0 {
        MediaType::Video
    } else if has_video_compl {
        MediaType::LivePhoto
    } else {
        MediaType::Image
    }
}

fn parse_album_record(rec: &JsonValue) -> Option<PhotoAlbum> {
    let fields = rec.get("fields").and_then(JsonValue::as_object);
    if field_i64(fields, "isDeleted") == Some(1) {
        return None;
    }
    let id = non_empty_str(rec.get("recordName").and_then(JsonValue::as_str))?;
    if id == ROOT_FOLDER_RECORD_NAME || id == PROJECT_ROOT_FOLDER_RECORD_NAME {
        return None;
    }

    let parent_id = field_string(fields, "parentId")
        .filter(|p| p != ROOT_FOLDER_RECORD_NAME && p != PROJECT_ROOT_FOLDER_RECORD_NAME);

    let name = decode_base64_field(field_string(fields, "albumNameEnc").as_deref(), "");
    let album_type = field_i64(fields, "albumType").unwrap_or(0);
    let position = field_i64(fields, "position").unwrap_or(0);
    let sort_type = field_i64(fields, "sortType");
    let sort_ascending = field_bool(fields, "sortAscending");
    let imported_by_bundle = field_string(fields, "importedByBundleIdentifierEnc")
        .map(|enc| decode_base64_field(Some(&enc), ""))
        .filter(|s| !s.is_empty());
    let record_change_tag = non_empty_str(rec.get("recordChangeTag").and_then(JsonValue::as_str));

    Some(PhotoAlbum {
        id,
        name,
        kind: AlbumKind::from_raw(album_type),
        parent_id,
        position,
        sort_type,
        sort_ascending,
        imported_by_bundle,
        record_change_tag,
    })
}

fn parse_relation_record(rec: &JsonValue) -> Option<PhotoAlbumRelation> {
    let record_name = non_empty_str(rec.get("recordName").and_then(JsonValue::as_str))?;
    let fields = rec.get("fields").and_then(JsonValue::as_object);
    let album_id =
        field_string(fields, "containerId").or_else(|| field_string(fields, "parentId"))?;
    let asset_id = field_string(fields, "itemId")?;
    let position = field_i64(fields, "position").unwrap_or(0);
    let is_key_asset = field_bool(fields, "isKeyAsset");
    let record_change_tag = non_empty_str(rec.get("recordChangeTag").and_then(JsonValue::as_str));

    Some(PhotoAlbumRelation {
        record_name,
        album_id,
        asset_id,
        position,
        is_key_asset,
        record_change_tag,
    })
}

struct ParsedResource {
    url: Option<SignedMediaUrl>,
    size_bytes: Option<u64>,
}

fn field_resource(
    fields: Option<&BTreeMap<String, JsonValue>>,
    key: &str,
) -> Result<ParsedResource, PhotosError> {
    let Some(val) = fields.and_then(|f| f.get(key)).and_then(|v| v.get("value")) else {
        return Ok(ParsedResource {
            url: None,
            size_bytes: None,
        });
    };
    let Some(obj) = val.as_object() else {
        return Ok(ParsedResource {
            url: None,
            size_bytes: None,
        });
    };
    let url = match non_empty_str(obj.get("downloadURL").and_then(JsonValue::as_str)) {
        Some(raw) => Some(SignedMediaUrl::parse(&raw)?),
        None => None,
    };
    let size_bytes = obj
        .get("size")
        .and_then(JsonValue::as_i64_truncating)
        .filter(|&n| n > 0)
        .and_then(|n| u64::try_from(n).ok());

    Ok(ParsedResource { url, size_bytes })
}

fn field_string(fields: Option<&BTreeMap<String, JsonValue>>, key: &str) -> Option<String> {
    let val = fields?.get(key)?.get("value")?;
    non_empty_str(val.as_str())
}

fn field_i64(fields: Option<&BTreeMap<String, JsonValue>>, key: &str) -> Option<i64> {
    let val = fields?.get(key)?.get("value")?;
    val.as_i64_truncating()
}

fn field_bool(fields: Option<&BTreeMap<String, JsonValue>>, key: &str) -> bool {
    let Some(val) = fields.and_then(|f| f.get(key)).and_then(|v| v.get("value")) else {
        return false;
    };
    if let Some(b) = val.as_bool() {
        return b;
    }
    val.as_i64_truncating().is_some_and(|n| n != 0)
}

fn field_positive_u32(fields: Option<&BTreeMap<String, JsonValue>>, key: &str) -> Option<u32> {
    let raw = field_i64(fields, key)?;
    if raw <= 0 {
        return None;
    }
    u32::try_from(raw).ok()
}

fn field_orientation(fields: Option<&BTreeMap<String, JsonValue>>, key: &str) -> Option<u8> {
    let raw = field_i64(fields, key)?;
    if !(1..=8).contains(&raw) {
        return None;
    }
    u8::try_from(raw).ok()
}

fn field_master_ref(fields: Option<&BTreeMap<String, JsonValue>>, key: &str) -> Option<String> {
    let val = fields?.get(key)?.get("value")?;
    if let Some(record_name) = non_empty_str(val.get("recordName").and_then(JsonValue::as_str)) {
        return Some(record_name);
    }
    non_empty_str(val.as_str())
}

fn non_empty_str(raw: Option<&str>) -> Option<String> {
    raw.filter(|s| !s.is_empty()).map(str::to_owned)
}

fn push_unique(list: &mut Vec<String>, seen: &mut HashSet<String>, item: String) {
    if seen.insert(item.clone()) {
        list.push(item);
    }
}
