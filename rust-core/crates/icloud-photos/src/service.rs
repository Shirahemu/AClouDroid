//! Read-only iCloud Photos service core (`PhotosService`).
//!
//! Coordinates validated CloudKit request construction, explicit bounds,
//! cooperative cancellation, structured error classification, and streaming
//! `CookieFree` media downloads. Contains no write/upload/delete operations
//! and no global mutable state.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use icloud_transport::CancellationToken;

use crate::config::{
    DEFAULT_QUERY_RESULTS_LIMIT, MAX_QUERY_RESULTS_LIMIT, MIN_QUERY_RESULTS_LIMIT,
    MediaDownloadLimits, PRIMARY_SYNC_ZONE, PaginationLimits, PhotosLimits, PhotosServiceContext,
    ReadOnlyPhotosEndpoint,
};
use crate::error::PhotosError;
use crate::json::JsonValue;
use crate::media::{MediaDownloadRequest, MediaDownloadResult, MediaSink, download_media_to_sink};
use crate::model::{
    AlbumAssetsPage, LibraryCounts, PhotoAlbum, PhotoChangesPage, PhotoPage, RecentlyDeletedIds,
    RefreshUrlsResult, SmartAlbum, ZoneStatus,
};
use crate::parser::{
    CursorTracker, check_delta_progress, classify_cloudkit_http_error, finalize_albums,
    parse_album_assets_page, parse_albums_page, parse_hyperion_counts, parse_photo_changes,
    parse_photo_page, parse_recently_deleted_ids_page, parse_refresh_urls, parse_zones_list,
};
use crate::transport::{ApiRequest, PhotosTransport};

/// Default `desiredKeys` requested on library, changes, and smart-album queries
/// (`go-core/photos.go:defaultDesiredKeys`, `CONTRACT.md` Op 3).
pub const DEFAULT_DESIRED_KEYS: &[&str] = &[
    "recordName",
    "recordType",
    "recordChangeTag",
    "masterRef",
    "assetDate",
    "addedDate",
    "isFavorite",
    "isHidden",
    "isDeleted",
    "duration",
    "orientation",
    "customRenderedValue",
    "itemType",
    "filenameEnc",
    "originalOrientation",
    "resOriginalRes",
    "resOriginalFileType",
    "resOriginalWidth",
    "resOriginalHeight",
    "resJPEGThumbRes",
    "resJPEGThumbWidth",
    "resJPEGThumbHeight",
    "resJPEGMedRes",
    "resJPEGMedWidth",
    "resJPEGMedHeight",
    "resOriginalVidComplRes",
    "faces",
    "locationEnc",
];

const REFRESH_URL_DESIRED_KEYS: &[&str] = &[
    "resJPEGThumbRes",
    "resJPEGMedRes",
    "resOriginalRes",
    "resOriginalVidComplRes",
];

const RECENTLY_DELETED_ID_DESIRED_KEYS: &[&str] =
    &["recordName", "recordType", "masterRef", "isDeleted"];

const ALBUMS_DESIRED_KEYS: &[&str] = &[
    "recordName",
    "recordType",
    "recordChangeTag",
    "albumNameEnc",
    "albumType",
    "parentId",
    "position",
    "sortType",
    "sortAscending",
    "importedByBundleIdentifierEnc",
    "isDeleted",
];

const ALBUM_RELATION_EXTRA_KEYS: &[&str] = &[
    "containerId",
    "parentId",
    "itemId",
    "position",
    "isKeyAsset",
];

const RECENTLY_DELETED_EXTRA_KEYS: &[&str] = &["dateExpunged", "isExpunged"];

/// Request parameters for paginated library query (`records/query`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LibraryPageRequest {
    pub continuation_marker: Option<String>,
    pub results_limit: u16,
}

impl Default for LibraryPageRequest {
    fn default() -> Self {
        Self {
            continuation_marker: None,
            results_limit: DEFAULT_QUERY_RESULTS_LIMIT,
        }
    }
}

/// Request parameters for incremental changes (`records/changes`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangesRequest {
    pub sync_token: Option<String>,
    pub results_limit: u16,
}

impl Default for ChangesRequest {
    fn default() -> Self {
        Self {
            sync_token: None,
            results_limit: DEFAULT_QUERY_RESULTS_LIMIT,
        }
    }
}

/// Request parameters for batch signed URL lookup (`records/lookup`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefreshUrlsRequest {
    pub master_record_names: Vec<String>,
}

/// Request parameters for paginated Recently Deleted query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecentlyDeletedPageRequest {
    pub continuation_marker: Option<String>,
    pub results_limit: u16,
}

impl Default for RecentlyDeletedPageRequest {
    fn default() -> Self {
        Self {
            continuation_marker: None,
            results_limit: DEFAULT_QUERY_RESULTS_LIMIT,
        }
    }
}

/// Request parameters for paginated album membership triplets (`CPLContainerRelationLiveByAssetDate`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlbumAssetsRequest {
    pub album_id: String,
    pub continuation_marker: Option<String>,
    pub results_limit: u16,
}

impl AlbumAssetsRequest {
    pub fn new(album_id: impl Into<String>) -> Self {
        Self {
            album_id: album_id.into(),
            continuation_marker: None,
            results_limit: DEFAULT_QUERY_RESULTS_LIMIT,
        }
    }
}

/// Request parameters for paginated smart album or hidden album query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmartAlbumPageRequest {
    pub smart_album: SmartAlbum,
    pub continuation_marker: Option<String>,
    pub results_limit: u16,
}

impl SmartAlbumPageRequest {
    pub fn new(smart_album: SmartAlbum) -> Self {
        Self {
            smart_album,
            continuation_marker: None,
            results_limit: DEFAULT_QUERY_RESULTS_LIMIT,
        }
    }
}

/// Request parameters for `HyperionIndexCountLookup` batch count query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CountsRequest {
    pub index_count_ids: Vec<String>,
}

/// Read-only iCloud Photos service core.
pub struct PhotosService {
    context: PhotosServiceContext,
    transport: Arc<dyn PhotosTransport>,
    limits: PhotosLimits,
    media_limits: MediaDownloadLimits,
}

impl PhotosService {
    /// Creates a new read-only Photos service with validated limits.
    pub fn new(
        context: PhotosServiceContext,
        transport: Arc<dyn PhotosTransport>,
        limits: PhotosLimits,
        media_limits: MediaDownloadLimits,
    ) -> Result<Self, PhotosError> {
        limits.validate()?;
        media_limits.validate()?;
        Ok(Self {
            context,
            transport,
            limits,
            media_limits,
        })
    }

    pub const fn context(&self) -> &PhotosServiceContext {
        &self.context
    }

    pub const fn limits(&self) -> PhotosLimits {
        self.limits
    }

    pub const fn media_limits(&self) -> MediaDownloadLimits {
        self.media_limits
    }

    /// Op 2: Checks whether `PrimarySync` exists via `POST zones/list`.
    pub async fn check_primary_zone(
        &self,
        cancel: CancellationToken,
    ) -> Result<ZoneStatus, PhotosError> {
        let body = JsonValue::Object(BTreeMap::new());
        let resp = self
            .post_json(ReadOnlyPhotosEndpoint::ZonesList, &body, false, cancel)
            .await?;
        parse_zones_list(&resp)
    }

    /// Op 3: Fetches one paginated library page (`CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted`).
    pub async fn fetch_library_page(
        &self,
        req: LibraryPageRequest,
        cancel: CancellationToken,
    ) -> Result<PhotoPage, PhotosError> {
        validate_query_limit(req.results_limit)?;
        let marker = normalize_optional_token(req.continuation_marker);

        let mut payload = BTreeMap::new();
        payload.insert(
            "query".to_owned(),
            record_type_query("CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted"),
        );
        payload.insert("zoneID".to_owned(), primary_zone_json());
        payload.insert(
            "resultsLimit".to_owned(),
            JsonValue::Int(i64::from(req.results_limit)),
        );
        payload.insert("desiredKeys".to_owned(), string_array(DEFAULT_DESIRED_KEYS));
        if let Some(ref m) = marker {
            payload.insert(
                "continuationMarker".to_owned(),
                JsonValue::String(m.clone()),
            );
        }

        let resp = self
            .post_json(
                ReadOnlyPhotosEndpoint::RecordsQuery,
                &JsonValue::Object(payload),
                marker.is_some(),
                cancel,
            )
            .await?;
        parse_photo_page(&resp, false, self.limits.max_records_per_page)
    }

    /// Op 4: Fetches one incremental delta page via `POST records/changes`.
    pub async fn fetch_changes(
        &self,
        req: ChangesRequest,
        cancel: CancellationToken,
    ) -> Result<PhotoChangesPage, PhotosError> {
        validate_query_limit(req.results_limit)?;
        let prev_token = normalize_optional_token(req.sync_token);

        let mut payload = BTreeMap::new();
        payload.insert("zoneID".to_owned(), primary_zone_json());
        payload.insert(
            "resultsLimit".to_owned(),
            JsonValue::Int(i64::from(req.results_limit)),
        );
        payload.insert("desiredKeys".to_owned(), string_array(DEFAULT_DESIRED_KEYS));
        if let Some(ref tok) = prev_token {
            payload.insert("syncToken".to_owned(), JsonValue::String(tok.clone()));
        }

        let resp = self
            .post_json(
                ReadOnlyPhotosEndpoint::RecordsChanges,
                &JsonValue::Object(payload),
                prev_token.is_some(),
                cancel,
            )
            .await?;
        let page = parse_photo_changes(&resp, self.limits.max_records_per_page)?;
        check_delta_progress(
            prev_token.as_deref(),
            page.sync_token.as_deref(),
            page.more_coming,
        )?;
        Ok(page)
    }

    /// Op 5: Batch-refreshes signed CDN URLs via `POST records/lookup`.
    ///
    /// Empty input short-circuits locally with zero network calls.
    pub async fn refresh_asset_urls(
        &self,
        req: RefreshUrlsRequest,
        cancel: CancellationToken,
    ) -> Result<RefreshUrlsResult, PhotosError> {
        if cancel.is_cancelled() {
            return Err(PhotosError::Cancelled);
        }
        if req.master_record_names.is_empty() {
            return Ok(RefreshUrlsResult::default());
        }
        if req.master_record_names.len() > self.limits.max_lookup_batch_size {
            return Err(PhotosError::InvalidInput(
                "master_record_names exceeds max_lookup_batch_size",
            ));
        }

        let mut records_json = Vec::with_capacity(req.master_record_names.len());
        for name in &req.master_record_names {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(PhotosError::InvalidInput(
                    "master record name must not be empty",
                ));
            }
            let mut rec_obj = BTreeMap::new();
            rec_obj.insert(
                "recordName".to_owned(),
                JsonValue::String(trimmed.to_owned()),
            );
            records_json.push(JsonValue::Object(rec_obj));
        }

        let mut payload = BTreeMap::new();
        payload.insert("records".to_owned(), JsonValue::Array(records_json));
        payload.insert("zoneID".to_owned(), primary_zone_json());
        payload.insert(
            "desiredKeys".to_owned(),
            string_array(REFRESH_URL_DESIRED_KEYS),
        );

        let resp = self
            .post_json(
                ReadOnlyPhotosEndpoint::RecordsLookup,
                &JsonValue::Object(payload),
                false,
                cancel,
            )
            .await?;
        parse_refresh_urls(&resp, self.limits.max_records_per_page)
    }

    /// Op 8 (full page): Fetches one page of soft-deleted photos (`CPLAssetAndMasterDeletedByExpungedDate`).
    pub async fn fetch_recently_deleted_page(
        &self,
        req: RecentlyDeletedPageRequest,
        cancel: CancellationToken,
    ) -> Result<PhotoPage, PhotosError> {
        validate_query_limit(req.results_limit)?;
        let marker = normalize_optional_token(req.continuation_marker);

        let mut keys: Vec<&str> =
            Vec::with_capacity(DEFAULT_DESIRED_KEYS.len() + RECENTLY_DELETED_EXTRA_KEYS.len());
        keys.extend_from_slice(DEFAULT_DESIRED_KEYS);
        keys.extend_from_slice(RECENTLY_DELETED_EXTRA_KEYS);

        let mut payload = BTreeMap::new();
        payload.insert(
            "query".to_owned(),
            record_type_query("CPLAssetAndMasterDeletedByExpungedDate"),
        );
        payload.insert("zoneID".to_owned(), primary_zone_json());
        payload.insert(
            "resultsLimit".to_owned(),
            JsonValue::Int(i64::from(req.results_limit)),
        );
        payload.insert("desiredKeys".to_owned(), string_array(&keys));
        if let Some(ref m) = marker {
            payload.insert(
                "continuationMarker".to_owned(),
                JsonValue::String(m.clone()),
            );
        }

        let resp = self
            .post_json(
                ReadOnlyPhotosEndpoint::RecordsQuery,
                &JsonValue::Object(payload),
                marker.is_some(),
                cancel,
            )
            .await?;
        parse_photo_page(&resp, true, self.limits.max_records_per_page)
    }

    /// Op 8 (bounded ID sweep): Collects recently-deleted asset & master IDs with explicit
    /// `max_pages` and visited-cursor cycle detection.
    pub async fn fetch_recently_deleted_ids(
        &self,
        initial_marker: Option<String>,
        pagination: Option<PaginationLimits>,
        cancel: CancellationToken,
    ) -> Result<RecentlyDeletedIds, PhotosError> {
        let mut tracker = CursorTracker::new(pagination.unwrap_or(self.limits.pagination))?;
        let mut marker = normalize_optional_token(initial_marker);
        if let Some(ref m) = marker {
            tracker.seed_cursor(m)?;
        }

        let mut deleted_ids = Vec::new();
        let mut seen_ids = HashSet::new();

        loop {
            if cancel.is_cancelled() {
                return Err(PhotosError::Cancelled);
            }

            let mut payload = BTreeMap::new();
            payload.insert(
                "query".to_owned(),
                record_type_query("CPLAssetAndMasterDeletedByExpungedDate"),
            );
            payload.insert("zoneID".to_owned(), primary_zone_json());
            payload.insert(
                "desiredKeys".to_owned(),
                string_array(RECENTLY_DELETED_ID_DESIRED_KEYS),
            );
            payload.insert(
                "resultsLimit".to_owned(),
                JsonValue::Int(i64::from(MAX_QUERY_RESULTS_LIMIT)),
            );
            if let Some(ref m) = marker {
                payload.insert(
                    "continuationMarker".to_owned(),
                    JsonValue::String(m.clone()),
                );
            }

            let resp = self
                .post_json(
                    ReadOnlyPhotosEndpoint::RecordsQuery,
                    &JsonValue::Object(payload),
                    marker.is_some(),
                    cancel.clone(),
                )
                .await?;
            let (page_ids, next_marker) =
                parse_recently_deleted_ids_page(&resp, self.limits.max_records_per_page)?;
            for id in page_ids {
                if seen_ids.insert(id.clone()) {
                    deleted_ids.push(id);
                }
            }

            match tracker.advance(next_marker.as_deref())? {
                Some(next) => marker = Some(next),
                None => break,
            }
        }

        Ok(RecentlyDeletedIds {
            deleted_ids,
            pages_fetched: tracker.pages_fetched(),
        })
    }

    /// Op 9: Lists all live user albums and folders via `CPLAlbumByPositionLive` with
    /// bounded pagination, cycle detection, virtual root filtering, deduplication, and sorting.
    pub async fn fetch_albums(
        &self,
        pagination: Option<PaginationLimits>,
        cancel: CancellationToken,
    ) -> Result<Vec<PhotoAlbum>, PhotosError> {
        let mut tracker = CursorTracker::new(pagination.unwrap_or(self.limits.pagination))?;
        let mut marker: Option<String> = None;
        let mut collected = Vec::new();

        loop {
            if cancel.is_cancelled() {
                return Err(PhotosError::Cancelled);
            }

            let mut payload = BTreeMap::new();
            payload.insert(
                "query".to_owned(),
                record_type_query("CPLAlbumByPositionLive"),
            );
            payload.insert("zoneID".to_owned(), primary_zone_json());
            payload.insert(
                "resultsLimit".to_owned(),
                JsonValue::Int(i64::from(MAX_QUERY_RESULTS_LIMIT)),
            );
            payload.insert("desiredKeys".to_owned(), string_array(ALBUMS_DESIRED_KEYS));
            if let Some(ref m) = marker {
                payload.insert(
                    "continuationMarker".to_owned(),
                    JsonValue::String(m.clone()),
                );
            }

            let resp = self
                .post_json(
                    ReadOnlyPhotosEndpoint::RecordsQuery,
                    &JsonValue::Object(payload),
                    marker.is_some(),
                    cancel.clone(),
                )
                .await?;
            let (mut page_albums, next_marker) =
                parse_albums_page(&resp, self.limits.max_records_per_page)?;
            collected.append(&mut page_albums);

            match tracker.advance(next_marker.as_deref())? {
                Some(next) => marker = Some(next),
                None => break,
            }
        }

        Ok(finalize_albums(collected))
    }

    /// Op 10: Fetches paginated album membership triplets (`CPLContainerRelationLiveByAssetDate`).
    pub async fn fetch_album_assets(
        &self,
        req: AlbumAssetsRequest,
        cancel: CancellationToken,
    ) -> Result<AlbumAssetsPage, PhotosError> {
        let album_id = req.album_id.trim();
        if album_id.is_empty() {
            return Err(PhotosError::InvalidInput("album_id is required"));
        }
        validate_query_limit(req.results_limit)?;
        let marker = normalize_optional_token(req.continuation_marker);

        let mut keys: Vec<&str> =
            Vec::with_capacity(DEFAULT_DESIRED_KEYS.len() + ALBUM_RELATION_EXTRA_KEYS.len());
        keys.extend_from_slice(DEFAULT_DESIRED_KEYS);
        keys.extend_from_slice(ALBUM_RELATION_EXTRA_KEYS);

        let query = filtered_query(
            "CPLContainerRelationLiveByAssetDate",
            "parentId",
            "EQUALS",
            "STRING",
            JsonValue::String(album_id.to_owned()),
        );

        let mut payload = BTreeMap::new();
        payload.insert("query".to_owned(), query);
        payload.insert("zoneID".to_owned(), primary_zone_json());
        payload.insert(
            "resultsLimit".to_owned(),
            JsonValue::Int(i64::from(req.results_limit)),
        );
        payload.insert("desiredKeys".to_owned(), string_array(&keys));
        if let Some(ref m) = marker {
            payload.insert(
                "continuationMarker".to_owned(),
                JsonValue::String(m.clone()),
            );
        }

        let resp = self
            .post_json(
                ReadOnlyPhotosEndpoint::RecordsQuery,
                &JsonValue::Object(payload),
                marker.is_some(),
                cancel,
            )
            .await?;
        parse_album_assets_page(&resp, self.limits.max_records_per_page)
    }

    /// Op 11: Fetches one paginated smart album or hidden album page.
    pub async fn fetch_smart_album_page(
        &self,
        req: SmartAlbumPageRequest,
        cancel: CancellationToken,
    ) -> Result<PhotoPage, PhotosError> {
        validate_query_limit(req.results_limit)?;
        let marker = normalize_optional_token(req.continuation_marker);

        let query = if req.smart_album == SmartAlbum::Hidden {
            record_type_query("CPLAssetAndMasterHiddenByAssetDate")
        } else {
            filtered_query(
                "CPLAssetAndMasterInSmartAlbumByAssetDate",
                "smartAlbum",
                "EQUALS",
                "STRING",
                JsonValue::String(req.smart_album.as_wire_key().to_owned()),
            )
        };

        let mut payload = BTreeMap::new();
        payload.insert("query".to_owned(), query);
        payload.insert("zoneID".to_owned(), primary_zone_json());
        payload.insert(
            "resultsLimit".to_owned(),
            JsonValue::Int(i64::from(req.results_limit)),
        );
        payload.insert("desiredKeys".to_owned(), string_array(DEFAULT_DESIRED_KEYS));
        if let Some(ref m) = marker {
            payload.insert(
                "continuationMarker".to_owned(),
                JsonValue::String(m.clone()),
            );
        }

        let resp = self
            .post_json(
                ReadOnlyPhotosEndpoint::RecordsQuery,
                &JsonValue::Object(payload),
                marker.is_some(),
                cancel,
            )
            .await?;
        parse_photo_page(&resp, false, self.limits.max_records_per_page)
    }

    /// Op 13: Fetches library and smart-album counts via `internal/records/query/batch`
    /// (`HyperionIndexCountLookup`).
    pub async fn fetch_counts(
        &self,
        req: CountsRequest,
        cancel: CancellationToken,
    ) -> Result<LibraryCounts, PhotosError> {
        if cancel.is_cancelled() {
            return Err(PhotosError::Cancelled);
        }
        if req.index_count_ids.is_empty() {
            return Ok(LibraryCounts::default());
        }
        if req.index_count_ids.len() > 50 {
            return Err(PhotosError::InvalidInput(
                "index_count_ids exceeds maximum batch size of 50",
            ));
        }

        let mut id_values = Vec::with_capacity(req.index_count_ids.len());
        for id in &req.index_count_ids {
            let trimmed = id.trim();
            if trimmed.is_empty() {
                return Err(PhotosError::InvalidInput("indexCountID must not be empty"));
            }
            id_values.push(JsonValue::String(trimmed.to_owned()));
        }

        let query = filtered_query(
            "HyperionIndexCountLookup",
            "indexCountID",
            "IN",
            "STRING_LIST",
            JsonValue::Array(id_values),
        );

        let mut query_obj = BTreeMap::new();
        query_obj.insert("resultsLimit".to_owned(), JsonValue::Int(50));
        query_obj.insert("zoneWide".to_owned(), JsonValue::Bool(true));
        query_obj.insert("zoneID".to_owned(), primary_zone_json());
        query_obj.insert("query".to_owned(), query);

        let mut batch_payload = BTreeMap::new();
        batch_payload.insert(
            "batch".to_owned(),
            JsonValue::Array(vec![JsonValue::Object(query_obj)]),
        );

        let resp = self
            .post_json(
                ReadOnlyPhotosEndpoint::InternalRecordsQueryBatch,
                &JsonValue::Object(batch_payload),
                false,
                cancel,
            )
            .await?;
        parse_hyperion_counts(&resp, self.limits.max_records_per_page)
    }

    /// Op 14: Streams a signed CDN media resource in `CookieFree` scope into a caller-owned
    /// atomic [`MediaSink`], enforcing independent limits, identity encoding, status-specific
    /// URL refresh semantics, and container magic-byte validation.
    pub async fn download_media<S: MediaSink>(
        &self,
        req: MediaDownloadRequest,
        cancel: CancellationToken,
        sink: S,
    ) -> Result<MediaDownloadResult<S::Output>, PhotosError> {
        download_media_to_sink(
            self.transport.as_ref(),
            self.media_limits,
            req,
            cancel,
            sink,
        )
        .await
    }

    async fn post_json(
        &self,
        endpoint: ReadOnlyPhotosEndpoint,
        payload: &JsonValue,
        had_cursor_or_token: bool,
        cancel: CancellationToken,
    ) -> Result<Bytes, PhotosError> {
        if cancel.is_cancelled() {
            return Err(PhotosError::Cancelled);
        }

        let url = self.context.endpoint_url(endpoint)?;
        let encoded = payload.to_json_bytes();
        if encoded.len() > self.limits.max_api_request_bytes {
            return Err(PhotosError::InvalidInput(
                "serialized CloudKit request exceeds max_api_request_bytes",
            ));
        }

        let api_req = ApiRequest {
            url,
            body: Bytes::from(encoded),
            user_agent: self.context.user_agent().to_owned(),
            max_response_bytes: self.limits.max_api_response_bytes,
            cancel,
        };

        let resp = self.transport.send_json(api_req).await?;
        crate::transport::IcloudTransportAdapter::ensure_session_final_scope(
            self.context.region(),
            resp.final_scope,
        )?;
        if resp.status != 200 {
            return Err(classify_cloudkit_http_error(
                resp.status,
                &resp.body,
                resp.retry_after_secs,
                had_cursor_or_token,
            ));
        }
        Ok(resp.body)
    }
}

impl fmt::Debug for PhotosService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhotosService")
            .field("context", &self.context)
            .field("limits", &self.limits)
            .field("media_limits", &self.media_limits)
            .finish_non_exhaustive()
    }
}

fn validate_query_limit(limit: u16) -> Result<(), PhotosError> {
    if !(MIN_QUERY_RESULTS_LIMIT..=MAX_QUERY_RESULTS_LIMIT).contains(&limit) {
        return Err(PhotosError::InvalidInput(
            "results_limit must be within 2..=200",
        ));
    }
    Ok(())
}

fn normalize_optional_token(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn primary_zone_json() -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert(
        "zoneName".to_owned(),
        JsonValue::String(PRIMARY_SYNC_ZONE.to_owned()),
    );
    JsonValue::Object(map)
}

fn record_type_query(record_type: &str) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert(
        "recordType".to_owned(),
        JsonValue::String(record_type.to_owned()),
    );
    JsonValue::Object(map)
}

fn filtered_query(
    record_type: &str,
    field_name: &str,
    comparator: &str,
    value_type: &str,
    value: JsonValue,
) -> JsonValue {
    let mut field_value = BTreeMap::new();
    field_value.insert("type".to_owned(), JsonValue::String(value_type.to_owned()));
    field_value.insert("value".to_owned(), value);

    let mut filter = BTreeMap::new();
    filter.insert(
        "fieldName".to_owned(),
        JsonValue::String(field_name.to_owned()),
    );
    filter.insert(
        "comparator".to_owned(),
        JsonValue::String(comparator.to_owned()),
    );
    filter.insert("fieldValue".to_owned(), JsonValue::Object(field_value));

    let mut query = BTreeMap::new();
    query.insert(
        "recordType".to_owned(),
        JsonValue::String(record_type.to_owned()),
    );
    query.insert(
        "filterBy".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(filter)]),
    );
    JsonValue::Object(query)
}

fn string_array(items: &[&str]) -> JsonValue {
    JsonValue::Array(
        items
            .iter()
            .map(|s| JsonValue::String((*s).to_owned()))
            .collect(),
    )
}
