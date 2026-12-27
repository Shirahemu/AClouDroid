# `icloud-photos` — Read-Only iCloud Photos Service Core

> **Status & Verification Boundary**
> - **Read-only scope only:** No upload, modify, trash/recover/expunge, or account re-authentication heuristics.
> - **Live Apple compatibility unverified:** All tests run offline against the synthetic fixture corpus in `docs/protocol/photos/` using a test-only fake transport. Passing these tests does **not** prove current live Apple server behavior or Advanced Data Protection compatibility.
> - **Independent of unmerged Session/Auth crates:** Authentication is injected through the crate-owned `CredentialProvider` trait and `PhotosTransport` boundary, with a real production adapter (`IcloudTransportAdapter`) consuming `icloud-transport` and `icloud-policy`.

## Public API Overview

- **Context & Endpoints (`config`)**
  - `PhotosServiceContext::new(region, ck_database_url, dsid, client_id)`: validates the `ckdatabasews` origin under `RequestScope::Session(region)` and scoped CloudKit host pattern (`ckdatabasews.icloud.com[.cn]` or `<partition>-ckdatabasews.icloud.com[.cn]`, with no silent Global/MainlandChina failover, no test-host bypass, and no path/query/userinfo/non-443 ports), canonicalizes away `:443` and trailing `/`, and constructs percent-encoded CloudKit Photos URLs restricted to typed `ReadOnlyPhotosEndpoint` variants and re-validated via `icloud-policy`.
  - `SignedMediaUrl::parse(raw)`: validates CDN media URLs strictly under `RequestScope::CookieFree` and treats them as secrets (`Debug` prints `SignedMediaUrl([REDACTED])`; `Display` is omitted).
- **Credentials & Transport (`credentials`, `transport`)**
  - `CredentialProvider` trait preserves an independent injected boundary (future `Account + generation` integration adapter is deferred). `SessionCookieSet` is a temporary bounded in-memory provider restricted to the exact evidence-backed Photos cookie subset (`X-APPLE-WEBAUTH-TOKEN`, `X-APPLE-WEBAUTH-HSA-TRUST`, `X-APPLE-WEBAUTH-PCS-CloudKit`, and optional `X-APPLE-WEBAUTH-PCS-Photos`, matched case-insensitively): it rejects unknown cookies (including other `X-APPLE-WEBAUTH-*` names), case-insensitive duplicates, values > 4096 bytes, and control/whitespace chars, strips quotes and `$`-prefixed RFC 2965 attributes, requires the three core CloudKit Photos cookies before issuing credentials, zeroizes values immediately on replacement and drop, and redacts `Debug`. No global mutable session, disk cookie persistence, or long-lived cookie copies in the transport adapter.
  - `PhotosTransport` async trait and `IcloudTransportAdapter` wrapping `icloud_transport::Transport` + `CredentialProvider`. Before requesting session credentials, `IcloudTransportAdapter::send_json` defensively enforces `validate_read_only_photos_api_url` (requiring `Session(Region)`, a scoped `ckdatabasews` origin, and one of the five supported read-only Photos paths). API calls run in `Session(Region)` with `AllowGzip` and regional `Origin`/`Referer`; CDN media downloads run in `CookieFree` with `IdentityOnly` and zero session credentials.
  - `IcloudTransportAdapter` consumes typed, bounded `ResponseHead::retry_after()` (capped at `MAX_RETRY_AFTER`, delta-seconds only) and `ResponseHead::content_range()` (`ContentRange`) from `icloud-transport` with no raw or generic header access.
- **Streaming Media Retrieval (`media`)**
  - `download_media` streams `CookieFree` signed CDN URLs into an RAII-guarded (`SinkGuard`) caller-owned atomic `MediaSink` (`write_chunk`, `commit`, `abort`), guaranteeing `abort()` across early errors, sink write failures, async future drop/abort, and post-EOF cancellation immediately before `commit()`.
  - Enforces strict `Range` semantics: ranged requests reject HTTP `200` (full/HTML body) and require HTTP `206` with a single validated `Content-Range` matching the requested start/end (allowing RFC 9110 EOF clamping), checked length, declared `Content-Length`, and exact delivered byte count.
  - Enforces independent `MediaDownloadLimits`, `IdentityOnly` encoding, status-specific refresh semantics (`403`/`410` -> `SignedUrlExpired`, never `AuthExpired`; `503` -> `CdnServiceUnavailable`), and bounded container magic-byte validation (`JPEG`, `PNG`, `GIF`, `WebP`, `ISO BMFF ftyp`, rejecting HTML/XML HTTP 200 error pages).
- **Read-Only CloudKit Operations (`service`, `model`, `parser`)**
  - `check_primary_zone` (`zones/list`)
  - `fetch_library_page` (`records/query` `CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted`)
  - `fetch_changes` (`records/changes`)
  - `refresh_asset_urls` (`records/lookup`, empty-input local short-circuit, per-record `serverErrorCode` reporting)
  - `fetch_recently_deleted_page` & `fetch_recently_deleted_ids` (`CPLAssetAndMasterDeletedByExpungedDate` with bounded pagination and visited-cursor cycle detection)
  - `fetch_albums` (`CPLAlbumByPositionLive` with bounded pagination, virtual root filtering, deduplication, and `(position ASC, name ASC)` sort)
  - `fetch_album_assets` (`CPLContainerRelationLiveByAssetDate` triplet parsing)
  - `fetch_smart_album_page` (11 supported `SmartAlbum` variants including `Hidden`)
  - `fetch_counts` (`internal/records/query/batch` `HyperionIndexCountLookup`)
- **Streaming Media Retrieval (`media`)**
  - `download_media` streams `CookieFree` signed CDN URLs into a caller-owned atomic `MediaSink` (`write_chunk`, `commit`, `abort`) without buffering full media in memory or embedding Android disk/permission logic.
  - Enforces independent `MediaDownloadLimits`, `IdentityOnly` encoding (including for `ByteRange` requests), status-specific refresh semantics (`403`/`410` -> `SignedUrlExpired`, never `AuthExpired`; `503` -> `CdnServiceUnavailable`), and container magic-byte validation (`JPEG`, `PNG`, `GIF`, `WebP`, `ISO BMFF ftyp`, rejecting HTML/XML HTTP 200 error pages).

## Explicit Limits

| Limit | Default | Enforcement |
| --- | --- | --- |
| `PhotosLimits::max_api_response_bytes` | `16 MiB` | Passed to `icloud-transport` per-request response cap |
| `PhotosLimits::max_api_request_bytes` | `512 KiB` | Checked before sending JSON body |
| `PhotosLimits::max_lookup_batch_size` | `200` | Checked locally in `refresh_asset_urls` |
| `PhotosLimits::max_records_per_page` | `2,000` | Checked during CloudKit JSON decoding |
| `PaginationLimits::max_pages` | `50` | Enforced by `CursorTracker` on multi-page sweeps |
| `PaginationLimits::max_tracked_cursors` | `256` | Enforced by `CursorTracker` cycle detection set |
| `MIN_QUERY_RESULTS_LIMIT..=MAX_QUERY_RESULTS_LIMIT` | `2..=200` | Checked locally before network I/O (`resultsLimit == 1` rejected) |
| `MediaDownloadLimits::max_media_bytes` | `512 MiB` | Independent streaming cap for full media downloads |
| `MediaDownloadLimits::max_thumbnail_bytes` | `16 MiB` | Independent streaming cap for thumbnail/preview downloads |
| `MediaDownloadLimits::magic_probe_bytes` | `64 B` | Maximum leading bytes buffered for container magic check |
| `json::MAX_JSON_DEPTH` | `64` | Bounded recursive-descent RFC-8259 JSON parser |

## Security & Privacy Guarantees

- `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"`.
- Every outbound API and media URL passes through `icloud_policy::validate` before transport execution; no raw URL or test-host bypass exists in production code.
- Signed media URLs, session cookies, DSIDs, continuation tokens (`CursorTracker`), filenames, and album names are redacted in `Debug` and excluded from `Display` and `PhotosError`.
- `PhotoItem::safe_thumbnail_url()` enforces that `Video` and `LivePhoto` thumbnails only use `thumb_url` and never fall back to `med_url`/`original_url`.
- `MediaSink::commit()` is called only after verified EOF, passing magic-byte validation (buffering at most `magic_probe_bytes` even for larger incoming frames), and staying within byte limits; all error/cancellation paths call `MediaSink::abort()`.

## Transport Header Contract (`Retry-After` & `Content-Range`)

`IcloudTransportAdapter` relies exclusively on typed, bounded accessors on `icloud_transport::ResponseHead` (`content_range()` and `retry_after()`), with no raw `HeaderMap`, no generic header lookup, and no new dependencies:
- `final_scope`: `IcloudTransportAdapter::send_json` and `PhotosService::post_json` verify `response.final_scope() == RequestScope::Session(region)` **before** reading or parsing the body, rejecting cross-origin redirects downgraded to `CookieFree` even if the redirected host returns plausible JSON.
- `Content-Range`: parsed strictly as a single satisfied RFC 9110 `bytes <start>-<end>/<total|*>` header for HTTP `206` only (duplicate, malformed, or unsatisfied `bytes */N` on `206` fail closed with `TransportError::ProtocolError`), while compliant `416 Range Not Satisfiable` (`bytes */N`) preserves status `416` with `content_range() == None`.
- `Retry-After`: parsed strictly as a single non-negative ASCII delta-seconds integer clamped to `MAX_RETRY_AFTER` (24 hours). HTTP-date `Retry-After` values, duplicates, or malformed values yield `None` safely so HTTP `429` responses are preserved as `PhotosError::RateLimited { http_status: 429, retry_after_secs: None }` for caller-driven backoff.

## Deferred Binary Metadata Formats

Binary plist and protobuf metadata fields are **explicitly deferred** from this first bounded implementation so we do not hand-roll untrusted binary decoders or add unvetted dependencies before maintained `plist` and `prost` crates are integrated:

- `CPLMaster.mediaMetaDataEnc` (`bplist00` EXIF/GPS — Op 6 `records_lookup_metadata`)
- `CPLAsset.locationEnc` (`bplist00` `CLLocation` — Op 7 `records_lookup_locations`)
- `CPLAsset.faces` (protobuf person UUIDs)
- `CPLPerson.detectionTypeEnc` (`bplist00` int64), `CPLMemory.assetList` (protobuf), and `CPLMemory.graphData` (`NSKeyedArchiver` `bplist00` — Op 12 `records_changes_collections`)

When `faces` or `locationEnc` is present on a `CPLAsset`, `PhotoItem` explicitly reports `BinaryMetadataStatus::DeferredUnparsed` and never exposes fabricated coordinates or person IDs.

## Documented Discrepancies vs Legacy Go (`go-core/`)

1. **`resultsLimit == 1` rejection:** Legacy Go (`go-core/photos.go`) clamps `limit <= 0 || limit > 200` to `100` but allows `limit == 1` through to CloudKit (which fails with HTTP 400 per `docs/PITFALLS.md` §14). Rust rejects `results_limit < 2 || results_limit > 200` locally before network I/O.
2. **Per-record errors on HTTP 200 `records/lookup`:** Legacy Go `RefreshAssetUrls` ignores `serverErrorCode` on individual lookup records and inserts empty URL entries. Rust inspects `serverErrorCode` and reports failures in `RefreshUrlsResult::record_errors` while keeping valid records in `urls`.
3. **Bounded pagination & cycle detection:** Legacy Go `FetchRecentlyDeleted` uses an unbounded `for {}` loop without cursor-repeat detection, and `FetchPhotoAlbums` checks only `next == prev`. Rust enforces `max_pages` and tracks all visited cursors (`HashSet`) to catch multi-hop cycles (`A -> B -> A`).
4. **Optional fields vs zero values:** Legacy Go uses `0` for absent timestamps, dimensions, and sizes, and drops `orientation`/`originalOrientation`. Rust preserves `Option<T>` for optional timestamps, dimensions, sizes, orientation (`1..=8`), and `Option<MasterPayload>` so unpaired `/records/changes` updates cannot clobber existing master fields.
5. **No global session, no silent region failover, no test-host bypass:** Legacy Go uses process-global `currentSession`, flips Global/MainlandChina on 421, and allows `extraBaseURLs` for `httptest`. Rust requires explicit `PhotosServiceContext` and `Region` with fail-closed `icloud-policy` validation.
6. **Duplicate `CPLAsset` IDs in a single page:** Legacy Go does not deduplicate repeated `CPLAsset.recordName` entries within a page. Rust deduplicates identical `assetId` (first-seen wins) while preserving multiple distinct `CPLAsset`s sharing the same `masterId`.
