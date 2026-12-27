//! Executable Rust tests verifying `icloud-photos` against the accepted synthetic
//! Photos protocol contract (`docs/protocol/photos/manifest.json` and all fixtures).
//!
//! - Uses a test-only fake `PhotosTransport` with zero real network calls.
//! - Splits legacy compatibility assertions from Rust hardening proposals.
//! - Asserts both generated outbound requests and normalized domain outputs.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use icloud_photos::json::{JsonValue, parse_bytes, parse_str};
use icloud_photos::{
    AlbumAssetsRequest, AlbumKind, ApiRequest, ApiResponse, BinaryMetadataStatus, BoxFuture,
    ByteRange, ChangesRequest, CloudKitServerErrorCode, ContentRange, CountsRequest,
    CredentialProvider, CursorTracker, DEFAULT_DESIRED_KEYS, ExpectedMediaKind,
    IcloudTransportAdapter, LibraryPageRequest, MediaChunkStream, MediaDownloadLimits,
    MediaDownloadRequest, MediaMagic, MediaRequest, MediaSink, MediaSinkError, MediaSizeClass,
    MediaStreamResponse, MediaType, PaginationLimits, PhotosError, PhotosLimits, PhotosService,
    PhotosServiceContext, PhotosTransport, ReadOnlyPhotosEndpoint, RecentlyDeletedPageRequest,
    RefreshUrlsRequest, SessionCookieSet, SignedMediaUrl, SmartAlbum, SmartAlbumPageRequest,
    validate_read_only_photos_api_url,
};
use icloud_policy::{RequestScope, Violation, validate};
use icloud_transport::{CancellationToken, SessionCredentials, Transport, TransportConfig};
use icloud_types::{ErrorCode, Region};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SYNTH_CK_URL: &str = "https://p99-ckdatabasews.icloud.com";
const SYNTH_DSID: &str = "0000000001";
const SYNTH_CLIENT_ID: &str = "00000000-0000-4000-8000-000000000001";

fn contract_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/protocol/photos")
}

fn load_json(rel_path: &str) -> TestResult<JsonValue> {
    let full = contract_root().join(rel_path);
    let raw = std::fs::read(&full)?;
    parse_bytes(&raw).map_err(|e| format!("failed to parse {}: {e:?}", full.display()).into())
}

#[derive(Clone, Debug)]
struct RecordedApiRequest {
    url: String,
    scope: RequestScope,
    user_agent: String,
    body_json: JsonValue,
}

#[derive(Clone, Debug)]
struct RecordedMediaRequest {
    url: String,
    scope: RequestScope,
    range: Option<ByteRange>,
    max_response_bytes: u64,
}

struct StubChunkStream {
    chunks: VecDeque<Result<Bytes, PhotosError>>,
}

impl StubChunkStream {
    fn from_chunks(chunks: Vec<Result<Bytes, PhotosError>>) -> Self {
        Self {
            chunks: VecDeque::from(chunks),
        }
    }
}

impl MediaChunkStream for StubChunkStream {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, PhotosError>> {
        let next = self.chunks.pop_front();
        Box::pin(async move {
            match next {
                Some(Ok(b)) => Ok(Some(b)),
                Some(Err(e)) => Err(e),
                None => Ok(None),
            }
        })
    }
}

struct FakePhotosTransport {
    api_responses: Mutex<VecDeque<Result<ApiResponse, PhotosError>>>,
    media_responses: Mutex<VecDeque<Result<MediaStreamResponse, PhotosError>>>,
    recorded_api: Mutex<Vec<RecordedApiRequest>>,
    recorded_media: Mutex<Vec<RecordedMediaRequest>>,
}

impl FakePhotosTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            api_responses: Mutex::new(VecDeque::new()),
            media_responses: Mutex::new(VecDeque::new()),
            recorded_api: Mutex::new(Vec::new()),
            recorded_media: Mutex::new(Vec::new()),
        })
    }

    fn push_api_response(&self, resp: Result<ApiResponse, PhotosError>) {
        if let Ok(mut q) = self.api_responses.lock() {
            q.push_back(resp);
        }
    }

    fn push_fixture_wire_response(&self, wire: &JsonValue) -> TestResult<()> {
        let resp = wire
            .get("response")
            .ok_or("wire fixture missing response object")?;
        let status_i64 = resp
            .get("http_status")
            .and_then(JsonValue::as_i64)
            .ok_or("wire fixture missing http_status")?;
        let status = u16::try_from(status_i64)?;
        let content_type = resp
            .get("headers")
            .and_then(|h| h.get("Content-Type"))
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let retry_after_secs = resp
            .get("headers")
            .and_then(|h| h.get("Retry-After"))
            .and_then(JsonValue::as_str)
            .and_then(|s| s.parse::<u64>().ok());

        let body = if let Some(raw_str) = resp.get("raw_body").and_then(JsonValue::as_str) {
            Bytes::from(raw_str.as_bytes().to_vec())
        } else if let Some(body_val) = resp.get("body") {
            Bytes::from(body_val.to_json_bytes())
        } else {
            Bytes::new()
        };

        self.push_api_response(Ok(ApiResponse {
            status,
            final_scope: RequestScope::Session(Region::Global),
            content_type,
            retry_after_secs,
            body,
        }));
        Ok(())
    }

    fn push_media_response(&self, resp: Result<MediaStreamResponse, PhotosError>) {
        if let Ok(mut q) = self.media_responses.lock() {
            q.push_back(resp);
        }
    }

    fn recorded_api(&self) -> Vec<RecordedApiRequest> {
        self.recorded_api
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn recorded_media(&self) -> Vec<RecordedMediaRequest> {
        self.recorded_media
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl PhotosTransport for FakePhotosTransport {
    fn send_json(&self, req: ApiRequest) -> BoxFuture<'_, Result<ApiResponse, PhotosError>> {
        let parsed_body = parse_bytes(&req.body).unwrap_or(JsonValue::Null);
        if let Ok(mut rec) = self.recorded_api.lock() {
            rec.push(RecordedApiRequest {
                url: req.url.url().as_str().to_owned(),
                scope: req.url.scope(),
                user_agent: req.user_agent,
                body_json: parsed_body,
            });
        }
        let next = self
            .api_responses
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front());
        Box::pin(async move {
            next.ok_or(PhotosError::InvalidInput(
                "no stubbed API response queued in FakePhotosTransport",
            ))?
        })
    }

    fn send_media(
        &self,
        req: MediaRequest,
    ) -> BoxFuture<'_, Result<MediaStreamResponse, PhotosError>> {
        if let Ok(mut rec) = self.recorded_media.lock() {
            rec.push(RecordedMediaRequest {
                url: req.url.as_validated_url().url().as_str().to_owned(),
                scope: req.url.as_validated_url().scope(),
                range: req.range,
                max_response_bytes: req.max_response_bytes,
            });
        }
        let next = self
            .media_responses
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front());
        Box::pin(async move {
            next.ok_or(PhotosError::InvalidInput(
                "no stubbed media response queued in FakePhotosTransport",
            ))?
        })
    }
}

struct AtomicMemorySink {
    buf: Vec<u8>,
    committed: Arc<Mutex<bool>>,
    aborted: Arc<Mutex<bool>>,
    fail_on_write: bool,
}

impl AtomicMemorySink {
    fn new() -> (Self, Arc<Mutex<bool>>, Arc<Mutex<bool>>) {
        let committed = Arc::new(Mutex::new(false));
        let aborted = Arc::new(Mutex::new(false));
        (
            Self {
                buf: Vec::new(),
                committed: Arc::clone(&committed),
                aborted: Arc::clone(&aborted),
                fail_on_write: false,
            },
            committed,
            aborted,
        )
    }
}

impl MediaSink for AtomicMemorySink {
    type Output = Vec<u8>;

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), MediaSinkError> {
        if self.fail_on_write {
            return Err(MediaSinkError);
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    fn commit(self) -> Result<Self::Output, MediaSinkError> {
        if let Ok(mut c) = self.committed.lock() {
            *c = true;
        }
        Ok(self.buf)
    }

    fn abort(self) {
        if let Ok(mut a) = self.aborted.lock() {
            *a = true;
        }
    }
}

fn build_service(transport: Arc<FakePhotosTransport>) -> TestResult<PhotosService> {
    let ctx = PhotosServiceContext::new(Region::Global, SYNTH_CK_URL, SYNTH_DSID, SYNTH_CLIENT_ID)?;
    Ok(PhotosService::new(
        ctx,
        transport,
        PhotosLimits::default(),
        MediaDownloadLimits::default(),
    )?)
}

#[test]
fn manifest_accounts_for_all_29_synthetic_cases() -> TestResult {
    let manifest = load_json("manifest.json")?;
    assert_eq!(
        manifest
            .get("corpus_synthetic")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        manifest
            .get("live_compatibility_verified")
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    let cases = manifest
        .get("cases")
        .and_then(JsonValue::as_array)
        .ok_or("manifest missing cases array")?;
    assert_eq!(cases.len(), 29);

    let mut compat_count = 0usize;
    let mut proposal_or_obs_count = 0usize;
    for c in cases {
        let et = c
            .get("evidence_type")
            .and_then(JsonValue::as_str)
            .ok_or("case missing evidence_type")?;
        if et == "compatibility_verified" {
            compat_count += 1;
        } else {
            proposal_or_obs_count += 1;
        }
    }
    assert_eq!(compat_count, 23);
    assert_eq!(proposal_or_obs_count, 6);
    Ok(())
}

mod compatibility {
    use super::*;

    #[tokio::test]
    async fn zones_list_primary_sync_ok_and_missing() -> TestResult {
        let wire_ok = load_json("fixtures/compatibility/zones_list_primary_sync_ok.wire.json")?;
        let exp_ok = load_json("fixtures/compatibility/zones_list_primary_sync_ok.expected.json")?;

        let transport = FakePhotosTransport::new();
        transport.push_fixture_wire_response(&wire_ok)?;
        let svc = build_service(Arc::clone(&transport))?;

        let zone = svc.check_primary_zone(CancellationToken::new()).await?;
        let reqs = transport.recorded_api();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            Some(reqs[0].url.as_str()),
            wire_ok
                .get("request")
                .and_then(|r| r.get("url"))
                .and_then(JsonValue::as_str)
        );
        assert_eq!(reqs[0].scope, RequestScope::Session(Region::Global));
        assert!(!reqs[0].user_agent.is_empty());
        assert_eq!(reqs[0].body_json, parse_str("{}")?);

        let exp_out = exp_ok.get("output").ok_or("missing output")?;
        assert_eq!(
            Some(zone.zone_name.as_str()),
            exp_out.get("zoneName").and_then(JsonValue::as_str)
        );
        assert_eq!(
            zone.sync_token.as_deref(),
            exp_out.get("syncToken").and_then(JsonValue::as_str)
        );

        // Missing PrimarySync -> ZoneMissing
        let wire_missing =
            load_json("fixtures/compatibility/zones_list_missing_primary_sync.wire.json")?;
        transport.push_fixture_wire_response(&wire_missing)?;
        let err = svc
            .check_primary_zone(CancellationToken::new())
            .await
            .err()
            .ok_or("expected ZoneMissing error")?;
        assert_eq!(err, PhotosError::ZoneMissing);
        assert_eq!(err.code(), ErrorCode::ZoneMissing);
        assert_eq!(err.http_status(), Some(200));
        Ok(())
    }

    #[tokio::test]
    async fn library_page_minimal_still_and_terminal_empty() -> TestResult {
        let wire = load_json("fixtures/compatibility/library_page_minimal_still_ok.wire.json")?;
        let exp = load_json("fixtures/compatibility/library_page_minimal_still_ok.expected.json")?;

        let transport = FakePhotosTransport::new();
        transport.push_fixture_wire_response(&wire)?;
        let svc = build_service(Arc::clone(&transport))?;

        let page = svc
            .fetch_library_page(
                LibraryPageRequest {
                    continuation_marker: None,
                    results_limit: 50,
                },
                CancellationToken::new(),
            )
            .await?;

        let reqs = transport.recorded_api();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            Some(reqs[0].url.as_str()),
            wire.get("request")
                .and_then(|r| r.get("url"))
                .and_then(JsonValue::as_str)
        );
        assert_eq!(
            reqs[0]
                .body_json
                .get("query")
                .and_then(|q| q.get("recordType"))
                .and_then(JsonValue::as_str),
            Some("CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted")
        );
        assert_eq!(
            reqs[0]
                .body_json
                .get("resultsLimit")
                .and_then(JsonValue::as_i64),
            Some(50)
        );
        let desired_len = reqs[0]
            .body_json
            .get("desiredKeys")
            .and_then(JsonValue::as_array)
            .map(|a| a.len());
        assert_eq!(desired_len, Some(DEFAULT_DESIRED_KEYS.len()));

        let exp_out = exp.get("output").ok_or("missing output")?;
        assert!(page.has_more);
        assert_eq!(
            page.continuation_marker.as_deref(),
            exp_out
                .get("continuationMarker")
                .and_then(JsonValue::as_str)
        );
        assert_eq!(
            page.sync_token.as_deref(),
            exp_out.get("syncToken").and_then(JsonValue::as_str)
        );
        assert_eq!(page.photos.len(), 1);
        let photo = &page.photos[0];
        assert_eq!(photo.id, "SYNTH-ASSET-0001");
        assert_eq!(photo.master_id.as_deref(), Some("SYNTH-MASTER-0001"));
        assert_eq!(photo.filename, "IMG_0001.HEIC");
        assert_eq!(photo.asset_date_ms, Some(1_700_000_000_000));
        assert_eq!(photo.added_date_ms, Some(1_700_000_001_000));
        assert!(photo.is_favorite);
        assert!(!photo.is_hidden);
        assert_eq!(photo.media_type, MediaType::Image);
        let master = photo.master.as_ref().ok_or("missing paired master")?;
        assert_eq!(master.item_type.as_deref(), Some("public.heic"));
        assert_eq!(master.width, Some(4032));
        assert_eq!(master.height, Some(3024));
        assert_eq!(master.size_bytes, Some(20480));
        assert!(master.thumb_url.is_some());
        assert!(master.med_url.is_some());
        assert!(master.original_url.is_some());

        // Terminal empty page
        let wire_empty =
            load_json("fixtures/compatibility/library_page_paginated_terminal_empty.wire.json")?;
        transport.push_fixture_wire_response(&wire_empty)?;
        let empty_page = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await?;
        assert!(empty_page.photos.is_empty());
        assert!(!empty_page.has_more);
        assert_eq!(empty_page.continuation_marker, None);
        Ok(())
    }

    #[tokio::test]
    async fn library_page_media_types_unpaired_deleted_and_optional() -> TestResult {
        let transport = FakePhotosTransport::new();
        let svc = build_service(Arc::clone(&transport))?;

        // 1. Media type precedence (Video > LivePhoto > Image)
        let wire_media =
            load_json("fixtures/compatibility/library_page_media_types_video_and_live.wire.json")?;
        let exp_media = load_json(
            "fixtures/compatibility/library_page_media_types_video_and_live.expected.json",
        )?;
        transport.push_fixture_wire_response(&wire_media)?;
        let page = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await?;
        let exp_photos = exp_media
            .get("output")
            .and_then(|o| o.get("photos"))
            .and_then(JsonValue::as_array)
            .ok_or("missing expected photos")?;
        assert_eq!(page.photos.len(), exp_photos.len());
        for (actual, expected) in page.photos.iter().zip(exp_photos.iter()) {
            assert_eq!(
                Some(actual.id.as_str()),
                expected.get("id").and_then(JsonValue::as_str)
            );
            assert_eq!(
                Some(actual.media_type.as_str()),
                expected.get("mediaType").and_then(JsonValue::as_str)
            );
            // Video/LivePhoto thumbnail safety rule: never fall back to med_url/original_url.
            if matches!(actual.media_type, MediaType::Video | MediaType::LivePhoto) {
                let expected_thumb = actual.master.as_ref().and_then(|m| m.thumb_url.as_ref());
                assert_eq!(actual.safe_thumbnail_url(), expected_thumb);
            }
        }

        // 2. Orphan master dropped; unpaired asset kept; duplicate masterId shared by 2 assets
        let wire_unpaired = load_json(
            "fixtures/compatibility/library_page_unpaired_and_duplicate_master.wire.json",
        )?;
        let exp_unpaired = load_json(
            "fixtures/compatibility/library_page_unpaired_and_duplicate_master.expected.json",
        )?;
        transport.push_fixture_wire_response(&wire_unpaired)?;
        let page = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await?;
        let exp_photos = exp_unpaired
            .get("output")
            .and_then(|o| o.get("photos"))
            .and_then(JsonValue::as_array)
            .ok_or("missing expected photos")?;
        assert_eq!(page.photos.len(), exp_photos.len());
        for (actual, expected) in page.photos.iter().zip(exp_photos.iter()) {
            assert_eq!(
                Some(actual.id.as_str()),
                expected.get("id").and_then(JsonValue::as_str)
            );
            assert_eq!(
                Some(actual.media_type.as_str()),
                expected.get("mediaType").and_then(JsonValue::as_str)
            );
        }
        // Unpaired asset has `master == None` so partial updates never clobber master fields.
        assert!(
            page.photos
                .iter()
                .any(|p| p.master.is_none() && p.media_type == MediaType::Unknown)
        );

        // 3. Deleted and hidden records
        let wire_del =
            load_json("fixtures/compatibility/library_page_deleted_and_hidden.wire.json")?;
        let exp_del =
            load_json("fixtures/compatibility/library_page_deleted_and_hidden.expected.json")?;
        transport.push_fixture_wire_response(&wire_del)?;
        let page = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await?;
        assert_eq!(page.photos.len(), 1);
        assert!(page.photos[0].is_hidden);
        let exp_deleted = exp_del
            .get("output")
            .and_then(|o| o.get("deletedIds"))
            .and_then(JsonValue::as_array)
            .ok_or("missing deletedIds")?;
        let exp_deleted_strs: Vec<&str> =
            exp_deleted.iter().filter_map(JsonValue::as_str).collect();
        let actual_deleted_strs: Vec<&str> = page.deleted_ids.iter().map(String::as_str).collect();
        assert_eq!(actual_deleted_strs, exp_deleted_strs);

        // 4. Optional absent and malformed fields
        let wire_opt = load_json(
            "fixtures/compatibility/library_page_optional_absent_and_malformed.wire.json",
        )?;
        let exp_opt = load_json(
            "fixtures/compatibility/library_page_optional_absent_and_malformed.expected.json",
        )?;
        transport.push_fixture_wire_response(&wire_opt)?;
        let page = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await?;
        assert_eq!(page.photos.len(), 1);
        let opt_photo = &page.photos[0];
        let exp_opt_photo = exp_opt
            .get("output")
            .and_then(|o| o.get("photos"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .ok_or("missing expected optional photo")?;
        assert_eq!(opt_photo.asset_date_ms, None);
        assert_eq!(
            Some(opt_photo.filename.as_str()),
            exp_opt_photo.get("filename").and_then(JsonValue::as_str)
        );
        let opt_master = opt_photo.master.as_ref().ok_or("missing master")?;
        assert_eq!(
            opt_master.width.map(i64::from),
            exp_opt_photo.get("width").and_then(JsonValue::as_i64)
        );
        assert_eq!(
            opt_master.height.map(i64::from),
            exp_opt_photo.get("height").and_then(JsonValue::as_i64)
        );
        Ok(())
    }

    #[tokio::test]
    async fn changes_refresh_recently_deleted_albums_smart_and_counts() -> TestResult {
        let transport = FakePhotosTransport::new();
        let svc = build_service(Arc::clone(&transport))?;

        // Changes (tombstone + soft delete)
        let wire_changes =
            load_json("fixtures/compatibility/changes_tombstone_and_soft_delete.wire.json")?;
        let exp_changes =
            load_json("fixtures/compatibility/changes_tombstone_and_soft_delete.expected.json")?;
        transport.push_fixture_wire_response(&wire_changes)?;
        let changes = svc
            .fetch_changes(
                ChangesRequest {
                    sync_token: Some("SYNTH-SYNC-TOKEN-001".to_owned()),
                    results_limit: 100,
                },
                CancellationToken::new(),
            )
            .await?;
        let exp_out = exp_changes.get("output").ok_or("missing output")?;
        assert_eq!(
            changes.sync_token.as_deref(),
            exp_out.get("syncToken").and_then(JsonValue::as_str)
        );
        assert_eq!(
            Some(changes.more_coming),
            exp_out.get("moreComing").and_then(JsonValue::as_bool)
        );
        assert!(!changes.deleted_ids.is_empty());

        // Batch URL refresh
        let wire_refresh = load_json("fixtures/compatibility/lookup_refresh_urls_ok.wire.json")?;
        transport.push_fixture_wire_response(&wire_refresh)?;
        let refreshed = svc
            .refresh_asset_urls(
                RefreshUrlsRequest {
                    master_record_names: vec!["SYNTH-MASTER-0001".to_owned()],
                },
                CancellationToken::new(),
            )
            .await?;
        assert!(refreshed.record_errors.is_empty());
        assert_eq!(refreshed.urls.len(), 1);
        let entry = refreshed
            .urls
            .values()
            .next()
            .ok_or("missing refreshed entry")?;
        assert!(entry.thumb_url.is_some());
        assert!(entry.video_compl_size_bytes.is_some());

        // Recently Deleted full page
        let wire_trash = load_json("fixtures/compatibility/recently_deleted_page_ok.wire.json")?;
        transport.push_fixture_wire_response(&wire_trash)?;
        let trash_page = svc
            .fetch_recently_deleted_page(
                RecentlyDeletedPageRequest::default(),
                CancellationToken::new(),
            )
            .await?;
        assert_eq!(trash_page.photos.len(), 1);
        assert!(trash_page.photos[0].is_deleted);
        assert!(trash_page.photos[0].date_expunged_ms.is_some());
        assert!(!trash_page.deleted_ids.is_empty());

        // Albums listing (filters system roots, dedups, sorts)
        let wire_albums =
            load_json("fixtures/compatibility/albums_list_filters_roots_and_dedups.wire.json")?;
        let exp_albums =
            load_json("fixtures/compatibility/albums_list_filters_roots_and_dedups.expected.json")?;
        transport.push_fixture_wire_response(&wire_albums)?;
        let albums = svc.fetch_albums(None, CancellationToken::new()).await?;
        let exp_album_arr = exp_albums
            .get("output")
            .and_then(|o| o.get("albums"))
            .and_then(JsonValue::as_array)
            .ok_or("missing expected albums")?;
        assert_eq!(albums.len(), exp_album_arr.len());
        for (actual, expected) in albums.iter().zip(exp_album_arr.iter()) {
            assert_eq!(
                Some(actual.id.as_str()),
                expected.get("id").and_then(JsonValue::as_str)
            );
            assert_eq!(
                Some(actual.name.as_str()),
                expected.get("name").and_then(JsonValue::as_str)
            );
            assert_eq!(
                Some(actual.kind.raw()),
                expected.get("albumType").and_then(JsonValue::as_i64)
            );
        }
        assert!(albums.iter().any(|a| a.kind == AlbumKind::Folder));

        // Album membership triplets
        let wire_triplets = load_json("fixtures/compatibility/album_assets_triplets_ok.wire.json")?;
        transport.push_fixture_wire_response(&wire_triplets)?;
        let triplets = svc
            .fetch_album_assets(
                AlbumAssetsRequest::new("SYNTH-ALBUM-01"),
                CancellationToken::new(),
            )
            .await?;
        assert_eq!(triplets.photos.len(), 1);
        assert_eq!(triplets.relations.len(), 1);
        assert_eq!(triplets.relations[0].asset_id, triplets.photos[0].id);

        // Smart album FAVORITE
        let wire_smart =
            load_json("fixtures/compatibility/smart_album_hidden_and_favorite_ok.wire.json")?;
        transport.push_fixture_wire_response(&wire_smart)?;
        let smart = svc
            .fetch_smart_album_page(
                SmartAlbumPageRequest::new(SmartAlbum::Favorite),
                CancellationToken::new(),
            )
            .await?;
        assert_eq!(smart.photos.len(), 1);

        // Hyperion counts
        let wire_counts = load_json("fixtures/compatibility/counts_hyperion_batch_ok.wire.json")?;
        transport.push_fixture_wire_response(&wire_counts)?;
        let counts = svc
            .fetch_counts(
                CountsRequest {
                    index_count_ids: vec!["CPLAssetByAssetDateWithoutHiddenOrDeleted".to_owned()],
                },
                CancellationToken::new(),
            )
            .await?;
        assert!(!counts.counts.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn compatibility_http_and_parse_error_fixtures() -> TestResult {
        let transport = FakePhotosTransport::new();
        let svc = build_service(Arc::clone(&transport))?;

        // 401 -> AuthExpired
        let wire_401 = load_json("fixtures/compatibility/error_auth_expired_401.wire.json")?;
        transport.push_fixture_wire_response(&wire_401)?;
        let err_401 = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await
            .err()
            .ok_or("expected 401 error")?;
        assert_eq!(err_401, PhotosError::AuthExpired { http_status: 401 });
        assert_eq!(err_401.code(), ErrorCode::AuthExpired);
        assert!(err_401.should_reset_cursor());

        // 421 -> AuthExpired
        let wire_421 = load_json("fixtures/compatibility/error_auth_expired_421.wire.json")?;
        transport.push_fixture_wire_response(&wire_421)?;
        let err_421 = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await
            .err()
            .ok_or("expected 421 error")?;
        assert_eq!(err_421, PhotosError::AuthExpired { http_status: 421 });
        assert_eq!(err_421.code(), ErrorCode::AuthExpired);

        // 429 -> RateLimited (retryable, does NOT reset cursor)
        let wire_429 = load_json("fixtures/compatibility/error_rate_limited_429.wire.json")?;
        transport.push_fixture_wire_response(&wire_429)?;
        let err_429 = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await
            .err()
            .ok_or("expected 429 error")?;
        assert_eq!(err_429.code(), ErrorCode::RateLimited);
        assert!(err_429.is_retryable());
        assert!(!err_429.should_reset_cursor());

        // Malformed JSON -> Parse
        let wire_parse = load_json("fixtures/compatibility/error_malformed_json_parse.wire.json")?;
        transport.push_fixture_wire_response(&wire_parse)?;
        let err_parse = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await
            .err()
            .ok_or("expected parse error")?;
        assert_eq!(err_parse, PhotosError::Parse);
        assert_eq!(err_parse.code(), ErrorCode::Parse);
        Ok(())
    }
}

mod proposals_and_hardening {
    use super::*;

    #[tokio::test]
    async fn proposal_lookup_per_record_error_http200() -> TestResult {
        let wire =
            load_json("fixtures/proposals/proposal_lookup_per_record_error_http200.wire.json")?;
        let transport = FakePhotosTransport::new();
        transport.push_fixture_wire_response(&wire)?;
        let svc = build_service(Arc::clone(&transport))?;

        let result = svc
            .refresh_asset_urls(
                RefreshUrlsRequest {
                    master_record_names: vec![
                        "SYNTH-MASTER-OK".to_owned(),
                        "SYNTH-MASTER-GONE".to_owned(),
                    ],
                },
                CancellationToken::new(),
            )
            .await?;

        assert_eq!(result.urls.len(), 1);
        assert!(result.urls.contains_key("SYNTH-MASTER-OK"));
        assert!(!result.urls.contains_key("SYNTH-MASTER-GONE"));
        assert_eq!(result.record_errors.len(), 1);
        assert_eq!(result.record_errors[0].record_name, "SYNTH-MASTER-GONE");
        assert_eq!(
            result.record_errors[0].server_error_code,
            CloudKitServerErrorCode::NotFound
        );
        Ok(())
    }

    #[tokio::test]
    async fn proposal_invalid_cursor_bad_request_resets_cursor() -> TestResult {
        let wire = load_json("fixtures/proposals/proposal_invalid_cursor_bad_request.wire.json")?;
        let transport = FakePhotosTransport::new();
        transport.push_fixture_wire_response(&wire)?;
        let svc = build_service(Arc::clone(&transport))?;

        let err = svc
            .fetch_library_page(
                LibraryPageRequest {
                    continuation_marker: Some("SYNTH-EXPIRED-CURSOR-000".to_owned()),
                    results_limit: 50,
                },
                CancellationToken::new(),
            )
            .await
            .err()
            .ok_or("expected BadRequest")?;

        assert_eq!(
            err,
            PhotosError::BadRequest {
                http_status: 400,
                server_error_code: Some(CloudKitServerErrorCode::BadRequest),
                reset_cursor: true,
            }
        );
        assert!(err.should_reset_cursor());
        assert!(!err.is_retryable());
        Ok(())
    }

    #[tokio::test]
    async fn proposal_cdn_stale_url_410_signals_refresh_not_reauth() -> TestResult {
        let wire = load_json("fixtures/proposals/proposal_cdn_stale_url_410_refresh.wire.json")?;
        let raw_url = wire
            .get("request")
            .and_then(|r| r.get("url"))
            .and_then(JsonValue::as_str)
            .ok_or("missing request url")?;
        let signed = SignedMediaUrl::parse(raw_url)?;

        let transport = FakePhotosTransport::new();
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 410,
            final_scope: RequestScope::CookieFree,
            content_type: Some("text/plain".to_owned()),
            content_length: Some(4),
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                b"Gone",
            ))])),
        }));
        let svc = build_service(Arc::clone(&transport))?;

        let (sink, committed, aborted) = AtomicMemorySink::new();
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url: signed,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await
            .err()
            .ok_or("expected SignedUrlExpired")?;

        assert_eq!(err, PhotosError::SignedUrlExpired { http_status: 410 });
        assert!(err.should_refresh_signed_url());
        assert_ne!(err.code(), ErrorCode::AuthExpired);
        assert!(!committed.lock().map(|g| *g).unwrap_or(true));
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));
        let media_reqs = transport.recorded_media();
        assert_eq!(media_reqs.len(), 1);
        assert_eq!(media_reqs[0].url, raw_url);
        assert_eq!(media_reqs[0].scope, RequestScope::CookieFree);
        assert_eq!(media_reqs[0].range, None);
        assert_eq!(
            media_reqs[0].max_response_bytes,
            MediaDownloadLimits::default().max_thumbnail_bytes
        );
        Ok(())
    }

    #[test]
    fn proposal_policy_cross_region_and_untrusted_host_rejected_before_network() -> TestResult {
        let cross_wire =
            load_json("fixtures/proposals/proposal_policy_cross_region_rejected.wire.json")?;
        let cross_url = cross_wire
            .get("request")
            .and_then(|r| r.get("url"))
            .and_then(JsonValue::as_str)
            .ok_or("missing cross-region url")?;
        // Extract origin from fixture URL (https://p99-ckdatabasews.icloud.com.cn)
        let origin = cross_url
            .split("/database/")
            .next()
            .ok_or("unexpected url format")?;
        let err = PhotosServiceContext::new(Region::Global, origin, SYNTH_DSID, SYNTH_CLIENT_ID)
            .err()
            .ok_or("expected WrongRegion violation")?;
        assert_eq!(err, PhotosError::Policy(Violation::WrongRegion));
        assert_eq!(err.code(), ErrorCode::PolicyViolation);

        let untrusted_wire =
            load_json("fixtures/proposals/proposal_policy_untrusted_host_rejected.wire.json")?;
        let untrusted_url = untrusted_wire
            .get("request")
            .and_then(|r| r.get("url"))
            .and_then(JsonValue::as_str)
            .ok_or("missing untrusted url")?;
        let err = SignedMediaUrl::parse(untrusted_url)
            .err()
            .ok_or("expected UntrustedHost violation")?;
        assert_eq!(err, PhotosError::Policy(Violation::UntrustedHost));
        assert_eq!(err.code(), ErrorCode::PolicyViolation);
        Ok(())
    }

    #[tokio::test]
    async fn proposal_pagination_cursor_loop_detected() -> TestResult {
        let wire =
            load_json("fixtures/proposals/proposal_pagination_cursor_loop_detected.wire.json")?;
        let transport = FakePhotosTransport::new();
        transport.push_fixture_wire_response(&wire)?;
        let svc = build_service(Arc::clone(&transport))?;

        let err = svc
            .fetch_recently_deleted_ids(
                Some("SYNTH-LOOP-CURSOR-A".to_owned()),
                Some(PaginationLimits {
                    max_pages: 5,
                    max_tracked_cursors: 10,
                }),
                CancellationToken::new(),
            )
            .await
            .err()
            .ok_or("expected PaginationLoop")?;

        assert_eq!(err, PhotosError::PaginationLoop);
        assert!(err.should_reset_cursor());
        assert_eq!(transport.recorded_api().len(), 1);
        Ok(())
    }
}

mod hardening_and_lifecycle {
    use super::*;

    #[tokio::test]
    async fn negative_inputs_rejected_without_network_io() -> TestResult {
        let transport = FakePhotosTransport::new();
        let svc = build_service(Arc::clone(&transport))?;

        // resultsLimit <= 1 or > 200 rejected locally (docs/PITFALLS.md §14).
        for bad_limit in [0u16, 1, 201] {
            let err = svc
                .fetch_library_page(
                    LibraryPageRequest {
                        continuation_marker: None,
                        results_limit: bad_limit,
                    },
                    CancellationToken::new(),
                )
                .await
                .err()
                .ok_or("expected limit error")?;
            assert!(matches!(err, PhotosError::InvalidInput(_)));
        }

        // Empty album_id rejected locally.
        assert!(matches!(
            svc.fetch_album_assets(AlbumAssetsRequest::new("   "), CancellationToken::new())
                .await,
            Err(PhotosError::InvalidInput(_))
        ));

        // Unsupported smart album rejected locally.
        assert!(matches!(
            SmartAlbum::parse("BURST"),
            Err(PhotosError::InvalidInput(_))
        ));

        // Empty refresh_asset_urls short-circuits with zero network calls.
        let empty_refresh = svc
            .refresh_asset_urls(
                RefreshUrlsRequest {
                    master_record_names: Vec::new(),
                },
                CancellationToken::new(),
            )
            .await?;
        assert!(empty_refresh.urls.is_empty());

        // Oversized refresh batch rejected locally.
        let too_many: Vec<String> = (0..201).map(|i| format!("SYNTH-M-{i}")).collect();
        assert!(matches!(
            svc.refresh_asset_urls(
                RefreshUrlsRequest {
                    master_record_names: too_many,
                },
                CancellationToken::new(),
            )
            .await,
            Err(PhotosError::InvalidInput(_))
        ));

        // Zero network calls were made across all negative cases.
        assert!(transport.recorded_api().is_empty());
        assert!(transport.recorded_media().is_empty());
        Ok(())
    }

    #[test]
    fn endpoint_url_encoding_and_scoped_origin_validation() -> TestResult {
        let ctx = PhotosServiceContext::new(
            Region::Global,
            "https://p99-ckdatabasews.icloud.com:443/",
            "dsid&inject=1",
            "client/id+space",
        )?;
        let url = ctx.endpoint_url(ReadOnlyPhotosEndpoint::ZonesList)?;
        let s = url.url().as_str();
        assert!(s.starts_with("https://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list?"));
        assert!(s.contains("dsid=dsid%26inject%3D1"));
        assert!(s.contains("clientId=client%2Fid%2Bspace"));

        // Non-HTTPS, localhost, port, userinfo, non-ckdatabasews host, and path on base URL rejected.
        for bad_base in [
            "http://p99-ckdatabasews.icloud.com",
            "https://127.0.0.1",
            "https://p99-ckdatabasews.icloud.com:8443",
            "https://user:pass@p99-ckdatabasews.icloud.com",
            "https://p99-ckdatabasews.icloud.com/extra",
            "https://setup.icloud.com",
            "https://p99-drivews.icloud.com",
        ] {
            assert!(PhotosServiceContext::new(Region::Global, bad_base, "1", "2").is_err());
        }

        // Write/mutating and non-Photos Session URLs rejected by validate_read_only_photos_api_url.
        for disallowed in [
            "https://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/records/modify",
            "https://setup.icloud.com/setup/ws/1/accountLogin",
            "https://p99-drivews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list",
            "https://p99-ckdatabasews.icloud.com/database/1/com.apple.drive/production/private/zones/list",
        ] {
            let v = validate(disallowed, RequestScope::Session(Region::Global))?;
            assert!(validate_read_only_photos_api_url(&v).is_err());
        }
        Ok(())
    }

    #[test]
    fn privacy_safe_debug_redacts_secrets_and_urls() -> TestResult {
        let signed = SignedMediaUrl::parse(
            "https://cvws.icloud-content.com/SYNTH/orig.heic?sig=SUPER_SECRET_SIG_TOKEN",
        )?;
        let signed_dbg = format!("{signed:?}");
        assert!(!signed_dbg.contains("SUPER_SECRET_SIG_TOKEN"));
        assert!(!signed_dbg.contains("orig.heic"));

        let ctx = PhotosServiceContext::new(
            Region::Global,
            SYNTH_CK_URL,
            "PRIVATE_DSID_999",
            "CLIENT_ID_ABC",
        )?;
        let ctx_dbg = format!("{ctx:?}");
        assert!(!ctx_dbg.contains("PRIVATE_DSID_999"));

        let cookies = SessionCookieSet::parse_header(
            Region::Global,
            r#"$Version=1; X-APPLE-WEBAUTH-TOKEN="SECRET_TOK_1"; X-APPLE-WEBAUTH-HSA-TRUST=SECRET_TRUST_2; X-APPLE-WEBAUTH-PCS-Cloudkit=SECRET_PCS_3"#,
        )?;
        assert!(cookies.has_required_cloudkit_cookies());
        let cookie_dbg = format!("{cookies:?}");
        assert!(!cookie_dbg.contains("SECRET_TOK_1"));
        assert!(!cookie_dbg.contains("SECRET_TRUST_2"));
        assert!(!cookie_dbg.contains("SECRET_PCS_3"));
        // Wrong region rejected by CredentialProvider.
        assert_eq!(
            cookies.session_credentials(Region::MainlandChina).err(),
            Some(PhotosError::Policy(Violation::WrongRegion))
        );

        // CursorTracker Debug redacts private continuation tokens.
        let mut tracker = CursorTracker::new(PaginationLimits::default())?;
        tracker.seed_cursor("SECRET-CONTINUATION-CURSOR-ALPHA")?;
        let _ = tracker.advance(Some("SECRET-CONTINUATION-CURSOR-BETA"))?;
        let tracker_dbg = format!("{tracker:?}");
        assert!(!tracker_dbg.contains("SECRET-CONTINUATION-CURSOR-ALPHA"));
        assert!(!tracker_dbg.contains("SECRET-CONTINUATION-CURSOR-BETA"));
        assert!(tracker_dbg.contains("seen_cursor_count: 2"));
        Ok(())
    }

    #[tokio::test]
    async fn production_adapter_rejects_disallowed_session_urls_before_requesting_credentials()
    -> TestResult {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingCreds(Arc<AtomicUsize>);
        impl CredentialProvider for CountingCreds {
            fn session_credentials(
                &self,
                _region: Region,
            ) -> Result<SessionCredentials, PhotosError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(SessionCredentials::new())
            }
        }

        let cred_calls = Arc::new(AtomicUsize::new(0));
        let transport = Arc::new(Transport::new(TransportConfig::default())?);
        let adapter = IcloudTransportAdapter::new(
            transport,
            Arc::new(CountingCreds(Arc::clone(&cred_calls))),
        );

        let disallowed_urls = [
            validate(
                "https://setup.icloud.com/setup/ws/1/accountLogin",
                RequestScope::Session(Region::Global),
            )?,
            validate(
                "https://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/records/modify",
                RequestScope::Session(Region::Global),
            )?,
            validate(
                "https://p99-drivews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list",
                RequestScope::Session(Region::Global),
            )?,
            validate(
                "https://cvws.icloud-content.com/database/1/com.apple.photos.cloud/production/private/zones/list",
                RequestScope::CookieFree,
            )?,
        ];

        for bad_url in disallowed_urls {
            let req = ApiRequest {
                url: bad_url,
                body: Bytes::from_static(b"{}"),
                user_agent: "TestUA".to_owned(),
                max_response_bytes: 1024,
                cancel: CancellationToken::new(),
            };
            let err = adapter
                .send_json(req)
                .await
                .err()
                .ok_or("expected adapter to reject disallowed API URL")?;
            assert!(matches!(err, PhotosError::InvalidInput(_)));
        }

        // Credentials were never requested for any disallowed destination.
        assert_eq!(cred_calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn media_magic_probe_bounds_single_frame_larger_than_probe_limit() -> TestResult {
        let transport = FakePhotosTransport::new();
        let svc = PhotosService::new(
            PhotosServiceContext::new(Region::Global, SYNTH_CK_URL, SYNTH_DSID, SYNTH_CLIENT_ID)?,
            Arc::clone(&transport) as Arc<dyn PhotosTransport>,
            PhotosLimits::default(),
            MediaDownloadLimits {
                max_media_bytes: 64 * 1024,
                max_thumbnail_bytes: 16 * 1024,
                magic_probe_bytes: 32,
            },
        )?;
        let url = SignedMediaUrl::parse("https://cvws.icloud-content.com/SYNTH/big.jpg?sig=FAKE")?;

        // 1. Valid 4096-byte JPEG delivered in a single frame (> 32-byte probe limit).
        let mut big_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        big_jpeg.resize(4096, 0x5A);
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("image/jpeg".to_owned()),
            content_length: Some(4096),
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from(
                big_jpeg.clone(),
            ))])),
        }));
        let (sink, committed, aborted) = AtomicMemorySink::new();
        let res = svc
            .download_media(
                MediaDownloadRequest {
                    url: url.clone(),
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await?;
        assert_eq!(res.detected_magic, Some(MediaMagic::Jpeg));
        assert_eq!(res.bytes_written, 4096);
        assert_eq!(res.output, big_jpeg);
        assert!(committed.lock().map(|g| *g).unwrap_or(false));
        assert!(!aborted.lock().map(|g| *g).unwrap_or(true));

        // 2. Invalid 4096-byte payload delivered in a single frame (> 32-byte probe limit)
        // is rejected immediately after inspecting only the 32-byte prefix.
        let big_garbage = vec![0x42; 4096];
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("application/octet-stream".to_owned()),
            content_length: Some(4096),
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from(
                big_garbage,
            ))])),
        }));
        let (sink, committed, aborted) = AtomicMemorySink::new();
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await
            .err()
            .ok_or("expected InvalidMediaContent")?;
        assert_eq!(err, PhotosError::InvalidMediaContent);
        assert!(!committed.lock().map(|g| *g).unwrap_or(true));
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));
        Ok(())
    }

    #[tokio::test]
    async fn streaming_media_magic_validation_limits_and_atomic_sink() -> TestResult {
        let transport = FakePhotosTransport::new();
        let svc = PhotosService::new(
            PhotosServiceContext::new(Region::Global, SYNTH_CK_URL, SYNTH_DSID, SYNTH_CLIENT_ID)?,
            Arc::clone(&transport) as Arc<dyn PhotosTransport>,
            PhotosLimits::default(),
            MediaDownloadLimits {
                max_media_bytes: 1024,
                max_thumbnail_bytes: 32,
                magic_probe_bytes: 32,
            },
        )?;
        let url = SignedMediaUrl::parse("https://cvws.icloud-content.com/SYNTH/p.jpg?sig=FAKE")?;

        // 1. Valid JPEG split across two small chunks commits atomically.
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("image/jpeg".to_owned()),
            content_length: Some(12),
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![
                Ok(Bytes::from_static(&[0xFF, 0xD8])),
                Ok(Bytes::from_static(&[0xFF, 0xE0, 0, 1, 2, 3, 4, 5, 6, 7])),
            ])),
        }));
        let (sink, committed, aborted) = AtomicMemorySink::new();
        let res = svc
            .download_media(
                MediaDownloadRequest {
                    url: url.clone(),
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await?;
        assert_eq!(res.detected_magic, Some(MediaMagic::Jpeg));
        assert_eq!(res.bytes_written, 12);
        assert_eq!(res.output.len(), 12);
        assert!(committed.lock().map(|g| *g).unwrap_or(false));
        assert!(!aborted.lock().map(|g| *g).unwrap_or(true));

        // 2. HTTP 200 HTML error page is rejected and sink is aborted.
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("text/html".to_owned()),
            content_length: Some(28),
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                b"<!DOCTYPE html><html>err</html>",
            ))])),
        }));
        let (sink, committed, aborted) = AtomicMemorySink::new();
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url: url.clone(),
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await
            .err()
            .ok_or("expected InvalidMediaContent")?;
        assert_eq!(err, PhotosError::InvalidMediaContent);
        assert!(!committed.lock().map(|g| *g).unwrap_or(true));
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));

        // 3. Video/ISO-BMFF container rejected for PreviewImage, accepted for AnySupportedMedia.
        let ftyp_bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00";
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("video/mp4".to_owned()),
            content_length: Some(ftyp_bytes.len() as u64),
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                ftyp_bytes,
            ))])),
        }));
        let (sink, _, aborted) = AtomicMemorySink::new();
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url: url.clone(),
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await
            .err()
            .ok_or("expected PreviewImage rejection")?;
        assert_eq!(err, PhotosError::InvalidMediaContent);
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));

        // 4. Exceeding independent thumbnail limit aborts sink with MediaTooLarge.
        let mut oversized = vec![0xFF, 0xD8, 0xFF, 0xE0];
        oversized.resize(40, 0xAA);
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("image/jpeg".to_owned()),
            content_length: None,
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from(
                oversized,
            ))])),
        }));
        let (sink, _, aborted) = AtomicMemorySink::new();
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url: url.clone(),
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await
            .err()
            .ok_or("expected MediaTooLarge")?;
        assert_eq!(err, PhotosError::MediaTooLarge);
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));

        // 5. Mid-file range download (206 Partial Content) with valid Content-Range.
        let valid_cr = ContentRange::parse("bytes 100-107/1000")?;
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 206,
            final_scope: RequestScope::CookieFree,
            content_type: Some("application/octet-stream".to_owned()),
            content_length: Some(8),
            content_range: Some(valid_cr),
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                b"12345678",
            ))])),
        }));
        let (sink, committed, _) = AtomicMemorySink::new();
        let range_res = svc
            .download_media(
                MediaDownloadRequest {
                    url: url.clone(),
                    size_class: MediaSizeClass::FullMedia,
                    expected_kind: ExpectedMediaKind::AnySupportedMedia,
                    range: Some(ByteRange::inclusive(100, 107)?),
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await?;
        assert_eq!(range_res.status, 206);
        assert_eq!(range_res.content_range, Some(valid_cr));
        assert_eq!(range_res.detected_magic, None);
        assert_eq!(range_res.output, b"12345678");
        assert!(committed.lock().map(|g| *g).unwrap_or(false));

        // 6. Cancellation aborts immediately without network I/O.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let (sink, _, aborted) = AtomicMemorySink::new();
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                cancel,
                sink,
            )
            .await
            .err()
            .ok_or("expected Cancelled")?;
        assert_eq!(err, PhotosError::Cancelled);
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));
        Ok(())
    }

    #[tokio::test]
    async fn deferred_binary_metadata_is_never_fabricated() -> TestResult {
        let transport = FakePhotosTransport::new();
        let body = r#"{
            "records": [
                {
                    "recordName": "SYNTH-ASSET-BIN",
                    "recordType": "CPLAsset",
                    "fields": {
                        "masterRef": { "value": { "recordName": "SYNTH-MASTER-BIN" } },
                        "faces": { "value": "FAKE_PROTOBUF_BASE64" },
                        "locationEnc": { "value": "FAKE_BPLIST_BASE64" }
                    }
                }
            ]
        }"#;
        transport.push_api_response(Ok(ApiResponse {
            status: 200,
            final_scope: RequestScope::Session(Region::Global),
            content_type: Some("application/json".to_owned()),
            retry_after_secs: None,
            body: Bytes::from(body.as_bytes().to_vec()),
        }));
        let svc = build_service(Arc::clone(&transport))?;
        let page = svc
            .fetch_library_page(LibraryPageRequest::default(), CancellationToken::new())
            .await?;
        assert_eq!(page.photos.len(), 1);
        assert_eq!(
            page.photos[0].faces_metadata,
            BinaryMetadataStatus::DeferredUnparsed
        );
        assert_eq!(
            page.photos[0].location_metadata,
            BinaryMetadataStatus::DeferredUnparsed
        );
        Ok(())
    }

    #[tokio::test]
    async fn multi_hop_cursor_cycle_page_limit_delta_stall_and_json_depth() -> TestResult {
        let transport = FakePhotosTransport::new();
        // A -> B -> A multi-hop cycle
        transport.push_api_response(Ok(ApiResponse {
            status: 200,
            final_scope: RequestScope::Session(Region::Global),
            content_type: Some("application/json".to_owned()),
            retry_after_secs: None,
            body: Bytes::from_static(br#"{"records":[],"continuationMarker":"CURSOR-B"}"#),
        }));
        transport.push_api_response(Ok(ApiResponse {
            status: 200,
            final_scope: RequestScope::Session(Region::Global),
            content_type: Some("application/json".to_owned()),
            retry_after_secs: None,
            body: Bytes::from_static(br#"{"records":[],"continuationMarker":"CURSOR-A"}"#),
        }));
        let svc = build_service(Arc::clone(&transport))?;
        let err = svc
            .fetch_recently_deleted_ids(
                Some("CURSOR-A".to_owned()),
                Some(PaginationLimits {
                    max_pages: 5,
                    max_tracked_cursors: 10,
                }),
                CancellationToken::new(),
            )
            .await
            .err()
            .ok_or("expected PaginationLoop")?;
        assert_eq!(err, PhotosError::PaginationLoop);

        // Page limit exceeded
        transport.push_api_response(Ok(ApiResponse {
            status: 200,
            final_scope: RequestScope::Session(Region::Global),
            content_type: Some("application/json".to_owned()),
            retry_after_secs: None,
            body: Bytes::from_static(br#"{"records":[],"continuationMarker":"CURSOR-NEXT"}"#),
        }));
        let err = svc
            .fetch_albums(
                Some(PaginationLimits {
                    max_pages: 1,
                    max_tracked_cursors: 1,
                }),
                CancellationToken::new(),
            )
            .await
            .err()
            .ok_or("expected PageLimitExceeded")?;
        assert_eq!(err, PhotosError::PageLimitExceeded);

        // Delta sync stall: moreComing=true with unchanged syncToken
        transport.push_api_response(Ok(ApiResponse {
            status: 200,
            final_scope: RequestScope::Session(Region::Global),
            content_type: Some("application/json".to_owned()),
            retry_after_secs: None,
            body: Bytes::from_static(
                br#"{"records":[],"syncToken":"STALL-TOK","moreComing":true}"#,
            ),
        }));
        let err = svc
            .fetch_changes(
                ChangesRequest {
                    sync_token: Some("STALL-TOK".to_owned()),
                    results_limit: 50,
                },
                CancellationToken::new(),
            )
            .await
            .err()
            .ok_or("expected delta PaginationLoop")?;
        assert_eq!(err, PhotosError::PaginationLoop);

        // Excessive JSON nesting depth rejected as Parse error
        let deep = format!("{}{}", "[".repeat(80), "]".repeat(80));
        assert!(parse_str(&deep).is_err());

        // SmartAlbum::Hidden routes to CPLAssetAndMasterHiddenByAssetDate without filterBy
        transport.push_api_response(Ok(ApiResponse {
            status: 200,
            final_scope: RequestScope::Session(Region::Global),
            content_type: Some("application/json".to_owned()),
            retry_after_secs: None,
            body: Bytes::from_static(br#"{"records":[]}"#),
        }));
        let _ = svc
            .fetch_smart_album_page(
                SmartAlbumPageRequest::new(SmartAlbum::Hidden),
                CancellationToken::new(),
            )
            .await?;
        let last_req = transport
            .recorded_api()
            .pop()
            .ok_or("missing recorded request")?;
        assert_eq!(
            last_req
                .body_json
                .get("query")
                .and_then(|q| q.get("recordType"))
                .and_then(JsonValue::as_str),
            Some("CPLAssetAndMasterHiddenByAssetDate")
        );
        assert!(
            last_req
                .body_json
                .get("query")
                .and_then(|q| q.get("filterBy"))
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn strict_range_rejects_200_missing_wrong_truncated_and_allows_eof_clamp() -> TestResult {
        let transport = FakePhotosTransport::new();
        let svc = build_service(Arc::clone(&transport))?;
        let url = SignedMediaUrl::parse("https://cvws.icloud-content.com/SYNTH/r.bin?sig=FAKE")?;

        // 1. Malformed ContentRange strings rejected by parser.
        for bad in [
            "bytes */100",
            "bytes 10-5/100",
            "bytes 0-100/100",
            "bytes 0-10/0",
            "items 0-10/100",
            "bytes 0-18446744073709551615/*",
            "bytes +0-10/100",
        ] {
            assert!(ContentRange::parse(bad).is_err());
        }

        // 2. HTTP 200 (HTML or full body) for a Range request fails and aborts sink.
        for body in [
            Bytes::from_static(b"<!DOCTYPE html><html>err</html>"),
            Bytes::from_static(&[0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4]),
        ] {
            transport.push_media_response(Ok(MediaStreamResponse {
                status: 200,
                final_scope: RequestScope::CookieFree,
                content_type: Some("image/jpeg".to_owned()),
                content_length: Some(body.len() as u64),
                content_range: None,
                retry_after_secs: None,
                stream: Box::new(StubChunkStream::from_chunks(vec![Ok(body)])),
            }));
            let (sink, committed, aborted) = AtomicMemorySink::new();
            let err = svc
                .download_media(
                    MediaDownloadRequest {
                        url: url.clone(),
                        size_class: MediaSizeClass::FullMedia,
                        expected_kind: ExpectedMediaKind::AnySupportedMedia,
                        range: Some(ByteRange::inclusive(10, 17)?),
                        max_bytes_override: None,
                    },
                    CancellationToken::new(),
                    sink,
                )
                .await
                .err()
                .ok_or("expected 200 on Range to fail")?;
            assert_eq!(err, PhotosError::InvalidMediaContent);
            assert!(!committed.lock().map(|g| *g).unwrap_or(true));
            assert!(aborted.lock().map(|g| *g).unwrap_or(false));
        }

        // 3. 206 missing Content-Range, wrong start, wrong end, un-clamped short end, CL mismatch.
        let invalid_206_cases: Vec<(Option<ContentRange>, Option<u64>, &'static [u8])> = vec![
            (None, Some(8), b"12345678"),
            (
                Some(ContentRange::parse("bytes 9-17/100")?),
                Some(9),
                b"123456789",
            ),
            (
                Some(ContentRange::parse("bytes 10-18/100")?),
                Some(9),
                b"123456789",
            ),
            (
                Some(ContentRange::parse("bytes 10-15/100")?),
                Some(6),
                b"123456",
            ),
            (
                Some(ContentRange::parse("bytes 10-17/100")?),
                Some(7),
                b"12345678",
            ),
            // Truncation: declared 8 bytes, delivered only 4 bytes.
            (
                Some(ContentRange::parse("bytes 10-17/100")?),
                Some(8),
                b"1234",
            ),
        ];
        for (cr, cl, payload) in invalid_206_cases {
            transport.push_media_response(Ok(MediaStreamResponse {
                status: 206,
                final_scope: RequestScope::CookieFree,
                content_type: Some("application/octet-stream".to_owned()),
                content_length: cl,
                content_range: cr,
                retry_after_secs: None,
                stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                    payload,
                ))])),
            }));
            let (sink, committed, aborted) = AtomicMemorySink::new();
            let err = svc
                .download_media(
                    MediaDownloadRequest {
                        url: url.clone(),
                        size_class: MediaSizeClass::FullMedia,
                        expected_kind: ExpectedMediaKind::AnySupportedMedia,
                        range: Some(ByteRange::inclusive(10, 17)?),
                        max_bytes_override: None,
                    },
                    CancellationToken::new(),
                    sink,
                )
                .await
                .err()
                .ok_or("expected invalid 206 range to fail")?;
            assert_eq!(err, PhotosError::InvalidMediaContent);
            assert!(!committed.lock().map(|g| *g).unwrap_or(true));
            assert!(aborted.lock().map(|g| *g).unwrap_or(false));
        }

        // 4. Valid RFC 9110 EOF-clamped range (requested 10..=17, total is 15 => bytes 10-14/15).
        let clamped_cr = ContentRange::parse("bytes 10-14/15")?;
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 206,
            final_scope: RequestScope::CookieFree,
            content_type: Some("application/octet-stream".to_owned()),
            content_length: Some(5),
            content_range: Some(clamped_cr),
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                b"abcde",
            ))])),
        }));
        let (sink, committed, aborted) = AtomicMemorySink::new();
        let ok_res = svc
            .download_media(
                MediaDownloadRequest {
                    url,
                    size_class: MediaSizeClass::FullMedia,
                    expected_kind: ExpectedMediaKind::AnySupportedMedia,
                    range: Some(ByteRange::inclusive(10, 17)?),
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await?;
        assert_eq!(ok_res.bytes_written, 5);
        assert_eq!(ok_res.content_range, Some(clamped_cr));
        assert!(committed.lock().map(|g| *g).unwrap_or(false));
        assert!(!aborted.lock().map(|g| *g).unwrap_or(true));

        // 5. Open-ended range (`bytes=100-`) rejects unknown total (`bytes 100-104/*`)
        // because EOF cannot be proven at the expected byte, and accepts known total (`100-104/105`).
        let open_url =
            SignedMediaUrl::parse("https://cvws.icloud-content.com/SYNTH/open.bin?sig=FAKE")?;
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 206,
            final_scope: RequestScope::CookieFree,
            content_type: Some("application/octet-stream".to_owned()),
            content_length: Some(5),
            content_range: Some(ContentRange::parse("bytes 100-104/*")?),
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                b"abcde",
            ))])),
        }));
        let (sink, committed, aborted) = AtomicMemorySink::new();
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url: open_url.clone(),
                    size_class: MediaSizeClass::FullMedia,
                    expected_kind: ExpectedMediaKind::AnySupportedMedia,
                    range: Some(ByteRange::from(100)),
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await
            .err()
            .ok_or("expected open-ended unknown total to fail")?;
        assert_eq!(err, PhotosError::InvalidMediaContent);
        assert!(!committed.lock().map(|g| *g).unwrap_or(true));
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));

        let open_cr = ContentRange::parse("bytes 100-104/105")?;
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 206,
            final_scope: RequestScope::CookieFree,
            content_type: Some("application/octet-stream".to_owned()),
            content_length: Some(5),
            content_range: Some(open_cr),
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                b"abcde",
            ))])),
        }));
        let (sink, committed, aborted) = AtomicMemorySink::new();
        let open_ok = svc
            .download_media(
                MediaDownloadRequest {
                    url: open_url,
                    size_class: MediaSizeClass::FullMedia,
                    expected_kind: ExpectedMediaKind::AnySupportedMedia,
                    range: Some(ByteRange::from(100)),
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                sink,
            )
            .await?;
        assert_eq!(open_ok.bytes_written, 5);
        assert_eq!(open_ok.content_range, Some(open_cr));
        assert!(committed.lock().map(|g| *g).unwrap_or(false));
        assert!(!aborted.lock().map(|g| *g).unwrap_or(true));
        Ok(())
    }

    #[tokio::test]
    async fn raii_sink_guard_aborts_on_future_drop_sink_errors_and_post_eof_cancel() -> TestResult {
        let transport = FakePhotosTransport::new();
        let svc = build_service(Arc::clone(&transport))?;
        let url = SignedMediaUrl::parse("https://cvws.icloud-content.com/SYNTH/s.jpg?sig=FAKE")?;

        // 1. Dropping the async future mid-stream invokes MediaSink::abort() via RAII Drop.
        struct PendingAfterFirstStream {
            sent_first: bool,
        }
        impl MediaChunkStream for PendingAfterFirstStream {
            fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, PhotosError>> {
                if !self.sent_first {
                    self.sent_first = true;
                    Box::pin(async { Ok(Some(Bytes::from_static(&[0xFF, 0xD8, 0xFF, 0xE0]))) })
                } else {
                    Box::pin(std::future::pending())
                }
            }
        }
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("image/jpeg".to_owned()),
            content_length: None,
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(PendingAfterFirstStream { sent_first: false }),
        }));
        let (sink, committed, aborted) = AtomicMemorySink::new();
        let fut = svc.download_media(
            MediaDownloadRequest {
                url: url.clone(),
                size_class: MediaSizeClass::Thumbnail,
                expected_kind: ExpectedMediaKind::PreviewImage,
                range: None,
                max_bytes_override: None,
            },
            CancellationToken::new(),
            sink,
        );
        // Timeout drops `fut` while suspended mid-stream.
        let timed_out = tokio::time::timeout(std::time::Duration::from_millis(20), fut).await;
        assert!(timed_out.is_err());
        assert!(!committed.lock().map(|g| *g).unwrap_or(true));
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));

        // 2. Sink write_chunk failure aborts sink via RAII.
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("image/jpeg".to_owned()),
            content_length: Some(4),
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                &[0xFF, 0xD8, 0xFF, 0xE0],
            ))])),
        }));
        let (mut failing_sink, committed, aborted) = AtomicMemorySink::new();
        failing_sink.fail_on_write = true;
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url: url.clone(),
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                failing_sink,
            )
            .await
            .err()
            .ok_or("expected MediaSinkFailed")?;
        assert_eq!(err, PhotosError::MediaSinkFailed);
        assert!(!committed.lock().map(|g| *g).unwrap_or(true));
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));

        // 3. Sink commit failure returns MediaSinkFailed with no committed output.
        struct FailCommitSink;
        impl MediaSink for FailCommitSink {
            type Output = ();
            fn write_chunk(&mut self, _chunk: &[u8]) -> Result<(), MediaSinkError> {
                Ok(())
            }
            fn commit(self) -> Result<Self::Output, MediaSinkError> {
                Err(MediaSinkError)
            }
            fn abort(self) {}
        }
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("image/jpeg".to_owned()),
            content_length: Some(4),
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(StubChunkStream::from_chunks(vec![Ok(Bytes::from_static(
                &[0xFF, 0xD8, 0xFF, 0xE0],
            ))])),
        }));
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url: url.clone(),
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                CancellationToken::new(),
                FailCommitSink,
            )
            .await
            .err()
            .ok_or("expected MediaSinkFailed on commit")?;
        assert_eq!(err, PhotosError::MediaSinkFailed);

        // 4. Cancellation triggered right at EOF (before commit) aborts sink and does NOT commit.
        struct CancelOnEofStream {
            sent: bool,
            cancel: CancellationToken,
        }
        impl MediaChunkStream for CancelOnEofStream {
            fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, PhotosError>> {
                if !self.sent {
                    self.sent = true;
                    Box::pin(async { Ok(Some(Bytes::from_static(&[0xFF, 0xD8, 0xFF, 0xE0]))) })
                } else {
                    self.cancel.cancel();
                    Box::pin(async { Ok(None) })
                }
            }
        }
        let cancel = CancellationToken::new();
        transport.push_media_response(Ok(MediaStreamResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("image/jpeg".to_owned()),
            content_length: Some(4),
            content_range: None,
            retry_after_secs: None,
            stream: Box::new(CancelOnEofStream {
                sent: false,
                cancel: cancel.clone(),
            }),
        }));
        let (sink, committed, aborted) = AtomicMemorySink::new();
        let err = svc
            .download_media(
                MediaDownloadRequest {
                    url,
                    size_class: MediaSizeClass::Thumbnail,
                    expected_kind: ExpectedMediaKind::PreviewImage,
                    range: None,
                    max_bytes_override: None,
                },
                cancel,
                sink,
            )
            .await
            .err()
            .ok_or("expected post-EOF Cancelled")?;
        assert_eq!(err, PhotosError::Cancelled);
        assert!(!committed.lock().map(|g| *g).unwrap_or(true));
        assert!(aborted.lock().map(|g| *g).unwrap_or(false));
        Ok(())
    }

    #[test]
    fn temporary_cookie_provider_enforces_scope_duplicates_required_and_replacement() -> TestResult
    {
        // Arbitrary and non-Photos X-APPLE-WEBAUTH-* cookies are rejected (exact-name allowlist).
        for disallowed in [
            "OTHER_COOKIE=abc",
            "X-APPLE-WEBAUTH-USER=u1",
            "X-APPLE-WEBAUTH-LOGIN=l1",
            "X-APPLE-WEBAUTH-VALIDATE=v1",
        ] {
            assert!(SessionCookieSet::parse_header(Region::Global, disallowed).is_err());
        }

        // Value exceeding 4096-byte shared limit is rejected.
        let oversized_val = format!("X-APPLE-WEBAUTH-TOKEN={}", "a".repeat(4097));
        assert!(SessionCookieSet::parse_header(Region::Global, &oversized_val).is_err());

        // Case-insensitive duplicate cookie names in parse_header rejected.
        assert!(
            SessionCookieSet::parse_header(
                Region::Global,
                "X-APPLE-WEBAUTH-TOKEN=a; X-APPLE-WEBAUTH-HSA-TRUST=b; X-APPLE-WEBAUTH-PCS-CloudKit=c; X-APPLE-WEBAUTH-PCS-Cloudkit=d"
            )
            .is_err()
        );

        // Control chars / spaces in value rejected.
        assert!(
            SessionCookieSet::parse_header(Region::Global, "X-APPLE-WEBAUTH-TOKEN=has space")
                .is_err()
        );

        // Missing required cookies fail closed on session_credentials().
        let incomplete =
            SessionCookieSet::parse_header(Region::Global, "X-APPLE-WEBAUTH-TOKEN=only_one")?;
        assert!(!incomplete.has_required_cloudkit_cookies());
        assert!(incomplete.session_credentials(Region::Global).is_err());

        // Accepts optional X-APPLE-WEBAUTH-PCS-Photos (case-insensitively) and replaces
        // existing keys case-insensitively without duplicating entries.
        let mut cookies = SessionCookieSet::parse_header(
            Region::Global,
            "X-APPLE-WEBAUTH-TOKEN=t1; X-APPLE-WEBAUTH-HSA-TRUST=tr1; X-APPLE-WEBAUTH-PCS-Cloudkit=p1; x-apple-webauth-pcs-photos=pp1",
        )?;
        assert_eq!(cookies.len(), 4);
        cookies.insert("X-APPLE-WEBAUTH-PCS-CloudKit", "p2")?;
        assert_eq!(cookies.len(), 4);
        let header = cookies.build_cookie_header()?;
        assert_eq!(
            header.expose_secret(),
            "X-APPLE-WEBAUTH-HSA-TRUST=tr1; X-APPLE-WEBAUTH-PCS-CloudKit=p2; X-APPLE-WEBAUTH-TOKEN=t1; x-apple-webauth-pcs-photos=pp1"
        );
        Ok(())
    }

    #[test]
    fn production_adapter_projects_typed_content_range_and_retry_after() -> TestResult {
        use std::time::Duration;

        // Same-origin Session(Global) response is accepted and projects Retry-After.
        let api_resp = IcloudTransportAdapter::project_api_response(
            Region::Global,
            RequestScope::Session(Region::Global),
            429,
            Some("application/json".to_owned()),
            Some(Duration::from_secs(75)),
            Bytes::from_static(b"{}"),
        )?;
        assert_eq!(api_resp.status, 429);
        assert_eq!(api_resp.final_scope, RequestScope::Session(Region::Global));
        assert_eq!(api_resp.retry_after_secs, Some(75));

        // Cross-origin redirect downgraded to CookieFree (even with plausible JSON) is rejected.
        let downgraded = IcloudTransportAdapter::project_api_response(
            Region::Global,
            RequestScope::CookieFree,
            200,
            Some("application/json".to_owned()),
            None,
            Bytes::from_static(
                br#"{"zones":[{"zoneID":{"zoneName":"PrimarySync"},"syncToken":"SYNTH-OK"}]}"#,
            ),
        );
        assert_eq!(
            downgraded.err(),
            Some(PhotosError::Policy(Violation::UntrustedHost))
        );

        // Wrong region Session(MainlandChina) for a Global request is also rejected.
        let wrong_region = IcloudTransportAdapter::project_api_response(
            Region::Global,
            RequestScope::Session(Region::MainlandChina),
            200,
            Some("application/json".to_owned()),
            None,
            Bytes::from_static(b"{}"),
        );
        assert_eq!(
            wrong_region.err(),
            Some(PhotosError::Policy(Violation::UntrustedHost))
        );

        let cr = ContentRange::parse("bytes 0-15/64")?;
        let media_resp = IcloudTransportAdapter::project_media_response(
            206,
            RequestScope::CookieFree,
            Some("image/jpeg".to_owned()),
            Some(16),
            Some(cr),
            Some(Duration::from_secs(12)),
            Box::new(StubChunkStream::from_chunks(Vec::new())),
        );
        assert_eq!(media_resp.status, 206);
        assert_eq!(media_resp.final_scope, RequestScope::CookieFree);
        assert_eq!(media_resp.content_length, Some(16));
        assert_eq!(media_resp.content_range, Some(cr));
        assert_eq!(media_resp.retry_after_secs, Some(12));
        Ok(())
    }

    #[tokio::test]
    async fn send_json_rejects_cookie_free_redirect_with_plausible_json_and_accepts_same_origin()
    -> TestResult {
        let transport = FakePhotosTransport::new();
        let svc = build_service(Arc::clone(&transport))?;

        let plausible_zone_json =
            br#"{"zones":[{"zoneID":{"zoneName":"PrimarySync"},"syncToken":"SYNTH-OK"}]}"#;

        // 1. CookieFree downgraded redirect carrying plausible valid JSON is rejected before parsing.
        transport.push_api_response(Ok(ApiResponse {
            status: 200,
            final_scope: RequestScope::CookieFree,
            content_type: Some("application/json".to_owned()),
            retry_after_secs: None,
            body: Bytes::from_static(plausible_zone_json),
        }));
        let err = svc
            .check_primary_zone(CancellationToken::new())
            .await
            .err()
            .ok_or("expected CookieFree redirect to be rejected")?;
        assert_eq!(err, PhotosError::Policy(Violation::UntrustedHost));
        assert_eq!(err.code(), ErrorCode::PolicyViolation);

        // 2. Same-origin Session(Global) response with the same payload is accepted.
        transport.push_api_response(Ok(ApiResponse {
            status: 200,
            final_scope: RequestScope::Session(Region::Global),
            content_type: Some("application/json".to_owned()),
            retry_after_secs: None,
            body: Bytes::from_static(plausible_zone_json),
        }));
        let zone = svc.check_primary_zone(CancellationToken::new()).await?;
        assert_eq!(zone.zone_name, "PrimarySync");
        assert_eq!(zone.sync_token.as_deref(), Some("SYNTH-OK"));
        Ok(())
    }
}
