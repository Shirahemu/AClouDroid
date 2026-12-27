# iCloud Photos Read-Only Protocol Contract (CloudKit Web)

> **Status & Provenance Notice**
> - **Synthetic evidence only:** Every fixture in `docs/protocol/photos/fixtures/` is synthetic, using unmistakably fake IDs, DSIDs, tokens, and signed-query strings.
> - **Live compatibility unverified:** This contract is extracted from the public Go (`go-core/`), Kotlin (`app/`), Rust (`rust-core/crates/icloud-types`, `rust-core/crates/icloud-policy`), and repository documentation (`docs/RUST_SUITE.md`, `docs/PRIVACY.md`, `docs/REFERENCE.md`, `docs/AGENTS.md`, `docs/PITFALLS.md`). Passing fixture validation does **not** prove current live Apple server behavior.
> - **Validator & evidence boundary:** `validate_fixtures.py` checks **schemas, strict types, path containment, `CookieFree` header hygiene, and offline URL/region/path policy**; it does **not** run Go or Rust parsers against the fixtures. Evidence labeled `compatibility_verified` is **source-level** (traced to named Go/Kotlin/Rust functions and unit tests), not proof that a real Go parser/test run executed these exact synthetic JSON files unless explicitly demonstrated.
> - **Architecture & Privacy Authority:** `docs/RUST_SUITE.md` and `docs/PRIVACY.md` are authoritative for Rust. Legacy Go/Kotlin behaviors (such as process-global `currentSession`, silent region failover, or test-host bypasses) are documented as legacy evidence, **not** carried forward into Rust.

## Evidence Classification Legend

Throughout this contract and `manifest.json`, every claim is tagged with one of three provenance levels:

| Tag | Meaning |
| --- | --- |
| **Verified (Source-Level Code/Tests)** | Source-level evidence directly traced to executable Go/Kotlin/Rust source code and unit tests in this checkout (not an execution of the Go parser on the synthetic JSON files themselves). |
| **Prior Observation (Docs)** | Documented in `docs/REFERENCE.md`, `docs/AGENTS.md`, or `docs/PITFALLS.md` from earlier device/probe runs, but not independently re-verified against live Apple endpoints here. |
| **Proposal (Rust Target)** | Recommended safety limit, stricter parsing rule, or architectural change for the future Rust Photos crate that differs from or extends Go behavior. |

---

## 1. Architecture, Regions, Allowlist, and Credential Scopes

### 1.1 Explicit Region Selection & Host Allowlist

Per `rust-core/crates/icloud-types/src/lib.rs` (`Region`) and `rust-core/crates/icloud-policy/src/lib.rs` (`RequestScope`, `TRUSTED_SUFFIXES`, `validate`):

| Region (`icloud_types::Region`) | Setup Base URL | Required `Origin` | Required `Referer` | Allowed `Session(Region)` Host Suffix |
| --- | --- | --- | --- | --- |
| `Region::Global` | `https://setup.icloud.com` | `https://www.icloud.com` | `https://www.icloud.com/` | `icloud.com` |
| `Region::MainlandChina` | `https://setup.icloud.com.cn` | `https://www.icloud.com.cn` | `https://www.icloud.com.cn/` | `icloud.com.cn` |

- **Verified (Code/Tests):** `rust-core/crates/icloud-policy/src/lib.rs` restricts all HTTPS destinations to `TRUSTED_SUFFIXES`: `icloud.com`, `icloud.com.cn`, `icloud-content.com`, `icloud-content.com.cn`, `apple.com`, `mzstatic.com`. Do **not** expand this allowlist.
- **Verified (Code/Tests):** `RequestScope::Session(Region)` enforces that account-authenticated API requests only target hosts matching the explicit account region suffix (`icloud.com` or `icloud.com.cn`). Cross-region requests return `Violation::WrongRegion` (`ErrorCode::PolicyViolation`).
- **Verified (Code/Tests):** `RequestScope::CookieFree` permits trusted Apple/CDN hosts (e.g., `cvws.icloud-content.com`, `cvws.icloud-content.com.cn`) without session cookies, `Origin`, or `Referer`. Cross-origin redirects permanently downgrade scope to `RequestScope::CookieFree`.
- **Incompatibility vs Legacy Go (Proposal):** Go's `Session.ValidateSession()` (`go-core/account.go`) silently flips `IsChinaMainland` between CN and Global on failure, and `validateAppleURL()` (`go-core/url_guard.go`) allows arbitrary `extraBaseURLs` for `httptest` mocks. Per `docs/RUST_SUITE.md`, the Rust crate **must not** silently fail over across regions and **must not** include production test-host bypasses.
- **Scope Boundary (Authority: `docs/RUST_SUITE.md`):** Apple web sessions grant broad account access. Local Android application scopes or per-service permissions must never be represented as Apple-issued service-level authorization.

### 1.2 Session Model & Required Cookies

- **Incompatibility vs Legacy Go (Proposal):** Go stores a process-global `*Session` (`currentSession` in `go-core/session.go`). Rust Photos **must not** use a global mutable session pointer; callers pass an owned/shared session handle and transport client explicitly.
- **Verified (Code/Tests) & Prior Observation:** Web session establishment requires three core cookies (`go-core/core.go` `GetSessionStateSummary`, `go-core/session_test.go` `TestNewSessionCookieParsing`, `docs/AGENTS.md` §4.2):
  - `X-APPLE-WEBAUTH-TOKEN`
  - `X-APPLE-WEBAUTH-HSA-TRUST`
  - `X-APPLE-WEBAUTH-PCS-CloudKit` (case-insensitive match required; `docs/PITFALLS.md` §6 notes WebView sometimes returns `X-APPLE-WEBAUTH-PCS-Cloudkit`)
  - Optional diagnostic check: `X-APPLE-WEBAUTH-PCS-Photos` (checked in `GetSessionStateSummary`).
- **Verified (Code/Tests):** Cookie parsing (`go-core/session.go` `NewSession`) must strip surrounding double quotes (`"..."`), skip RFC 2965 `$`-prefixed attributes (`$Path`, `$Version`), and serialize `Cookie` headers with sorted keys (`BuildCookieHeader`, `TestBuildCookieHeaderIsDeterministic`).
- **Verified (Code/Tests):** `Session.NewRequest` (`go-core/session.go`) attaches `User-Agent`, `Accept: */*`, `Content-Type: application/json` (when body non-empty), and—only for `Session(Region)` endpoints—`Origin`, `Referer`, and manually assembled `Cookie`. Cookie jars must **never** auto-attach cookies to `CookieFree` requests.
- **Verified (Code/Tests):** CloudKit `clientId` (`go-core/session.go`, `go-core/photos.go` `photosBaseURL`) must remain stable across a session's paginated queries because CloudKit binds `continuationMarker` to `clientId`.

### 1.3 Common CloudKit Photos URL Template

**Verified (Code/Tests):** `go-core/photos.go` `photosBaseURL(path)`:

```text
{ckDatabaseUrl}/database/1/com.apple.photos.cloud/production/private/{path}
  ?clientBuildNumber=2422Hotfix23
  &clientMasteringNumber=2422Hotfix23
  &clientId={clientId}
  &dsid={dsid}
  &remapEnums=true
  &getCurrentSyncToken=true
```

Note: `ckDatabaseUrl` returned by `/setup/ws/1/validate` may include an explicit `:443` suffix (`go-core/account.go` `normalizeDrivewsURL`). `icloud-policy` accepts default port 443 (`url.port_or_known_default() == Some(443)`), and normalizing away trailing `/` and `:443` is recommended for canonical comparison.

---

## 2. Read-Only Operation Catalog

### Op 1: Session Initialization & Endpoint Discovery (`session_validate`)

- **Source references:** `go-core/account.go` (`ValidateSession`, `doValidate`, `handleValidateResponse`, `TryAccountLoginRemediation`), `go-core/core.go` (`InitSession`), `go-core/session_test.go` (`TestNewSessionCookieParsing`).
- **Verb & Endpoint suffix:** `POST /setup/ws/1/validate?clientBuildNumber=2422Hotfix23&clientMasteringNumber=2422Hotfix23&clientId={uuid}&clientVersion=2.1` on `Region::setup_url()`.
  - Optional remediation path in Go: `POST /setup/ws/1/accountLogin` with `{"extended_login":true,"accountName":...,"dsWebAuthToken":...,"trustToken":...}`.
- **Body shape:** `{}`
- **Headers:** `User-Agent`, `Accept: */*`, `Content-Type: application/json`, `Origin`, `Referer`, `Cookie` (session cookies).
- **Credential scope:** `RequestScope::Session(Region)`.
- **Response fields:**
  - `dsInfo.dsid` (string) — required for all subsequent CloudKit query params.
  - `dsInfo.hsaVersion` (int).
  - `webservices.ckdatabasews.url` (string) and `webservices.ckdatabasews.status` (string) — base URL for Photos CloudKit (`https://pXX-ckdatabasews.icloud.com[.cn]:443`).
  - `pcsRequired` (bool), `trustTokens` (`string[]` — may appear on error responses in Go to update `X-APPLE-WEBAUTH-HSA-TRUST`).
  - Response `Set-Cookie` headers may rotate `X-APPLE-WEBAUTH-TOKEN` / `X-APPLE-WEBAUTH-VALIDATE`; save updated cookies without invalidating already-minted CDN URLs.
- **Failure semantics:**
  - HTTP `401` / `421` -> `ErrorCode::AuthExpired`.
  - Malformed JSON -> `ErrorCode::Parse`.
  - Missing `dsInfo.dsid` or `webservices.ckdatabasews.url` -> cannot proceed to Photos CloudKit (`ErrorCode::AuthExpired` in Go when `CKDatabaseURL == ""`).
  - **Rust divergence (Proposal):** Do not silently switch `Region::Global` <-> `Region::MainlandChina` on 421; surface `AuthExpired` / region mismatch explicitly.

---

### Op 2: Primary Zone Readiness & Initial Sync Token (`zones_list`)

- **Source references:** `go-core/photos.go` (`CheckPrimaryZone`), `go-core/photos_test.go` (`TestCheckPrimaryZone`).
- **Verb & Endpoint suffix:** `POST {photosBaseURL("zones/list")}`
- **Body shape:** `{}`
- **Headers:** Session API headers (`Origin`, `Referer`, `Cookie`, `User-Agent`, `Accept`, `Content-Type: application/json`).
- **Credential scope:** `RequestScope::Session(Region)`.
- **Response fields:**
  - `zones[]`: array of `{ "zoneID": { "zoneName": string }, "syncToken": string }`.
  - Normalized check: searches for `zoneID.zoneName == "PrimarySync"`. Returns `ready: true`, `zoneName: "PrimarySync"`, `syncToken`.
- **Failure semantics:**
  - HTTP `200` but `"PrimarySync"` absent -> `ErrorCode::ZoneMissing` (`ready: false`, `httpStatus: 200`).
  - HTTP `401`/`421` -> `AUTH_EXPIRED`; `429` -> `RATE_LIMITED`; `408`/`504` -> `TIMEOUT`; invalid JSON -> `PARSE`.

---

### Op 3: Paginated Library Query (`records_query_library`)

- **Source references:** `go-core/photos.go` (`FetchPhotoPage`, `parseRecords`, `parseRecordsWithOptions`, `defaultDesiredKeys`), `go-core/photos_test.go` (`TestFetchPhotoPageAndParse`, `TestOrphanMastersNotAdded`, `TestFetchPhotoPageReportsDeletedIds`, `TestLivePhotoParsesVideoComplSize`), `go-core/photos_mediatype_test.go`.
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/query")}`
- **Body shape:**
  ```json
  {
    "query": {
      "recordType": "CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted"
    },
    "zoneID": { "zoneName": "PrimarySync" },
    "resultsLimit": 100,
    "desiredKeys": ["recordName", "recordType", "recordChangeTag", "masterRef", "assetDate", "addedDate", "isFavorite", "isHidden", "isDeleted", "duration", "orientation", "customRenderedValue", "itemType", "filenameEnc", "originalOrientation", "resOriginalRes", "resOriginalFileType", "resOriginalWidth", "resOriginalHeight", "resJPEGThumbRes", "resJPEGThumbWidth", "resJPEGThumbHeight", "resJPEGMedRes", "resJPEGMedWidth", "resJPEGMedHeight", "resOriginalVidComplRes", "faces", "locationEnc"],
    "continuationMarker": "<optional cursor from prior page>"
  }
  ```
  - **Prior Observation (`docs/PITFALLS.md` §14):** `resultsLimit` **must be > 1** (passing `1` returns HTTP 400 `BAD_REQUEST: Result size limit must be greater than 1`). Go clamps `limit <= 0 || limit > 200` to `100` (note: Go does not guard `limit == 1`; Rust should enforce `2..=200`).
  - **Prior Observation (`docs/PITFALLS.md` §2):** A 200-record page yields ~100 photos because each photo returns both `CPLAsset` and `CPLMaster`.
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response fields:**
  - `records[]`: mixed `CPLAsset` and `CPLMaster` `CKRecord`s.
  - `continuationMarker` (string, optional): non-empty implies `hasMore = true`.
  - `syncToken` (string, optional).
  - Normalized output: `photos[]`, `deletedIds[]`, `continuationMarker`, `hasMore`, `syncToken`.
- **Failure semantics:** Standard `ClassifyHTTPStatus` mapping; malformed JSON -> `PARSE`.

---

### Op 4: Incremental Changes (`records_changes_photos`)

- **Source references:** `go-core/photos.go` (`FetchChanges`), `go-core/photos_test.go` (`TestFetchChanges`), `app/.../PhotoRepository.kt` (`mergeWithExistingAssets`).
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/changes")}`
- **Body shape:**
  ```json
  {
    "zoneID": { "zoneName": "PrimarySync" },
    "resultsLimit": 100,
    "desiredKeys": ["...defaultDesiredKeys..."],
    "syncToken": "<optional previous syncToken>"
  }
  ```
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response fields:**
  - `records[]`: changed `CPLAsset` / `CPLMaster` records and tombstones (`"deleted": true`).
  - `syncToken` (string): next delta token.
  - `moreComing` (bool): true when additional delta pages are immediately available.
  - Normalized output: `photos[]`, `deletedIds[]`, `syncToken`, `moreComing`.
- **Critical Pairing Note (Verified):** `/records/changes` frequently delivers an updated `CPLAsset` (e.g., `isFavorite` changed) **without** its `CPLMaster`. `parseRecords` emits the unpaired asset with `Filename = recordName` and `MediaType = ""` (or `"VIDEO"` if `duration > 0`). The repository merge layer (`PhotoRepository.mergeWithExistingAssets`) must preserve existing master-derived fields (`mediaType` `LIVE_PHOTO`/`VIDEO`, URLs, filename, dimensions, size, `videoComplSize`).
- **Critical Deletion Note (Prior Observation & Verified):** Soft-deleting a photo into "Recently Deleted" sets `isDeleted = 1` and does **not** emit a tombstone (`deleted: true`) until expunge (~30 days). See §3.5.

---

### Op 5: Batch Signed URL Refresh (`records_lookup_urls`)

- **Source references:** `go-core/photos.go` (`RefreshAssetUrls`), `go-core/photos_test.go` (`TestRefreshAssetUrls`, `TestLivePhotoParsesVideoComplSize`).
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/lookup")}`
- **Body shape:**
  ```json
  {
    "records": [{ "recordName": "<masterId>" }],
    "zoneID": { "zoneName": "PrimarySync" },
    "desiredKeys": [
      "resJPEGThumbRes",
      "resJPEGMedRes",
      "resOriginalRes",
      "resOriginalVidComplRes"
    ]
  }
  ```
  - Empty input list short-circuits locally with `success: true, urls: {}` (zero network call).
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response fields:**
  - `records[]`: `CPLMaster` records with `fields.res*.value.{downloadURL, size}`.
  - Normalized output: `urls` map keyed by `masterId` -> `{thumbUrl, medUrl, originalUrl, videoComplUrl, videoComplSize}`.
- **Failure semantics:** HTTP errors via `ClassifyHTTPStatus`. **Proposal:** Inspect per-record `serverErrorCode` / `reason` even on HTTP 200 (Go currently ignores per-record errors in `RefreshAssetUrls` and writes an empty `RefreshedURLs` entry).

---

### Op 6: On-Demand EXIF / GPS Metadata Lookup (`records_lookup_metadata`)

- **Source references:** `go-core/metadata.go` (`FetchPhotoMetadata`, `decodeMediaMetaData`, `parseGPS`), `go-core/metadata_test.go`, `app/.../PhotoExif.kt` (`PhotoExifParser`).
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/lookup")}`
- **Body shape:**
  ```json
  {
    "records": [{ "recordName": "<masterId>" }],
    "zoneID": { "zoneName": "PrimarySync" },
    "desiredKeys": ["mediaMetaDataEnc", "mediaMetaDataType", "resOriginalFingerprint"]
  }
  ```
  - **Verified (Code/Tests):** Capped at `maxMetadataBatch = 20` records per call (`go-core/metadata.go`). Deliberately excluded from `defaultDesiredKeys` because `mediaMetaDataEnc` is 742–3,859 bytes per record.
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response fields:**
  - `items` map keyed by `masterId` -> flat `PhotoMetadata` (`hasMetadata`, `cameraMake`, `cameraModel`, `lensModel`, `fNumber`, `exposureTime`, `iso`, `focalLength`, `focalLength35`, `exposureBias`, `brightness`, `dateTimeOriginal`, `pixelWidth`, `pixelHeight`, `colorModel`, `profileName`, `gps`, `originalFingerprint`).
- **Failure semantics:** Missing, empty, non-`bplist00`, or corrupt `mediaMetaDataEnc` is **not** an error; it normalizes to `hasMetadata: false` so callers can cache the negative result.

---

### Op 7: Batch Location Backfill Lookup (`records_lookup_locations`)

- **Source references:** `go-core/location_enc.go` (`FetchPhotoLocations`, `extractLocationsFromRecords`, `parseLocationEnc`), `go-core/location_enc_test.go`.
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/lookup")}`
- **Body shape:**
  ```json
  {
    "records": [{ "recordName": "<assetId>" }],
    "zoneID": { "zoneName": "PrimarySync" },
    "desiredKeys": ["locationEnc"]
  }
  ```
  - Capped at `maxLocationBatch = 200` records per call.
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response fields:** `items` map keyed by `assetId` -> `{latitude, longitude}`. Only records with valid non-(0,0) WGS-84 coordinates appear in `items`.

---

### Op 8: Recently Deleted Query (`records_query_recently_deleted`)

- **Source references:**
  - Full page view: `go-core/photos_trash.go` (`FetchRecentlyDeletedPhotos`), `go-core/photos_trash_test.go`.
  - ID-only reconciliation sweep: `go-core/photos.go` (`FetchRecentlyDeleted`), `go-core/photos_test.go` (`TestFetchRecentlyDeleted`).
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/query")}`
- **Body shape:**
  - `query.recordType`: `"CPLAssetAndMasterDeletedByExpungedDate"` (note: `"CPLAssetDeletedByExpungedDate"` is a count ID only and returns HTTP 404).
  - `zoneID`: `{"zoneName": "PrimarySync"}`.
  - Full page `desiredKeys`: `defaultDesiredKeys` + `["dateExpunged", "isExpunged"]`; `resultsLimit`: `1..=200` (default 100).
  - ID sweep `desiredKeys`: `["recordName", "recordType", "masterRef", "isDeleted"]`; `resultsLimit`: `200`.
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response fields:**
  - Full page: uses `parseRecordsWithOptions(records, true)` so soft-deleted assets (`isDeleted == 1`, `isExpunged != 1`, `deleted != true`) are returned in `photos[]` with `isDeleted: true` and `dateExpunged` (epoch ms), while expunged/tombstoned records go to `deletedIds[]`.
  - ID sweep: collects every `rec.RecordName` and non-empty `masterRef` into `deletedIds[]`.
- **Safety Gap in Go (Proposal):** `FetchRecentlyDeleted` loops `for { ... }` with no page cap and no cursor-repeat guard. Rust must bound pages and detect repeated cursors (see §5).

---

### Op 9: Albums & Folders Listing (`records_query_albums`)

- **Source references:** `go-core/photos_collections.go` (`FetchPhotoAlbums`, `parseAlbumRecord`), `go-core/photos_collections_test.go` (`TestFetchPhotoAlbums_FiltersSystemRootsAndDecodesFolders`).
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/query")}`
- **Body shape:**
  - `query.recordType`: `"CPLAlbumByPositionLive"` (prior observation: querying `CPLAlbum` directly returns `400 FIELD_NOT_QUERYABLE`).
  - `desiredKeys`: `["recordName", "recordType", "recordChangeTag", "albumNameEnc", "albumType", "parentId", "position", "sortType", "sortAscending", "importedByBundleIdentifierEnc", "isDeleted"]`.
  - `resultsLimit`: `200`.
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response normalization:**
  - Filters out `rec.Deleted`, `isDeleted == 1`, non-`CPLAlbum` records, duplicate `recordName`s, and virtual system roots (`"----Root-Folder----"`, `"----Project-Root-Folder----"`).
  - Normalizes `parentId` equal to either virtual system root to `""`.
  - `albumType`: `0` = user album, `3` = folder.
  - Decodes `albumNameEnc` and `importedByBundleIdentifierEnc` via Base64 UTF-8.
  - Sorts final list by `(position ASC, name ASC)`.
  - Go pagination cap: `maxAlbumQueryPages = 25` and stops if `continuationMarker == ""` or `continuationMarker == previousMarker`.

---

### Op 10: Album Membership & Asset Triplets (`records_query_album_assets`)

- **Source references:** `go-core/photos_collections.go` (`FetchAlbumAssets`, `parseRelationRecord`), `go-core/photos_collections_test.go` (`TestFetchAlbumAssets_ParsesTripletsAndRelations`).
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/query")}`
- **Body shape:**
  ```json
  {
    "query": {
      "recordType": "CPLContainerRelationLiveByAssetDate",
      "filterBy": [{
        "fieldName": "parentId",
        "comparator": "EQUALS",
        "fieldValue": { "type": "STRING", "value": "<albumId>" }
      }]
    },
    "zoneID": { "zoneName": "PrimarySync" },
    "resultsLimit": 100,
    "desiredKeys": ["...defaultDesiredKeys...", "containerId", "parentId", "itemId", "position", "isKeyAsset"]
  }
  ```
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response normalization:**
  - Single response carries triplets: `CPLContainerRelation` + `CPLAsset` + `CPLMaster`.
  - `photos` and `deletedIds` parsed via `parseRecords`.
  - `relations` parsed from non-deleted `CPLContainerRelation` records (`recordName` typically `<assetId>-IN-<albumId>`, `albumId = containerId || parentId`, `assetId = itemId`, `position`, `isKeyAsset`).

---

### Op 11: Smart Albums & Hidden Album (`records_query_smart_album`)

- **Source references:** `go-core/photos_collections.go` (`FetchSmartAlbumPage`, `validSmartAlbums`), `go-core/photos_collections_test.go` (`TestFetchSmartAlbumPage_ValidationAndRouting`).
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/query")}`
- **Supported smart album keys (case-normalized to uppercase):**
  - Filtered (`recordType: "CPLAssetAndMasterInSmartAlbumByAssetDate"`, `filterBy: [{fieldName: "smartAlbum", comparator: "EQUALS", fieldValue: {type: "STRING", value: "<KEY>"}}]`): `FAVORITE`, `VIDEO`, `LIVE`, `DEPTH`, `SCREENSHOT`, `PANORAMA`, `SELFIE`, `SLOMO`, `TIMELAPSE`, `ANIMATED`.
  - Hidden (`recordType: "CPLAssetAndMasterHiddenByAssetDate"`, no `filterBy`): `HIDDEN`.
  - Unsupported keys (e.g., `BURST`) are rejected locally before network I/O (`ErrCodeUnknown`).
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response normalization:** Same `PhotoPageResult` shape as Op 3 (`parseRecords`).

---

### Op 12: Collections, People, FaceCrops & Memories Delta (`records_changes_collections`)

- **Source references:** `go-core/photos_people_memories.go` (`FetchCollectionsChangesPage`, `RefreshFaceCropUrls`, `parsePersonRecord`, `parseFaceCropRecord`, `parseMemoryRecord`), `go-core/photos_collections_test.go` (`TestFetchCollectionsChangesPage_DecodesPeopleFacesAndMemories`, `TestRefreshFaceCropUrls_Success`).
- **Verb & Endpoint suffix:** `POST {photosBaseURL("records/changes")}` (and `POST {photosBaseURL("records/lookup")}` for `RefreshFaceCropUrls`).
- **Why `records/changes` (Prior Observation, `docs/REFERENCE.md` §2B.1):** `CPLPerson`, `CPLFaceCrop`, and `CPLMemory` return `400 FIELD_NOT_QUERYABLE` on `records/query` and must be synced via `records/changes`.
- **Body shape:** `zoneID: PrimarySync`, `resultsLimit: 200`, `desiredKeys: collectionsDesiredKeys`, optional `syncToken`.
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response normalization:** Partitions `records[]` by `recordType` into `albums` / `deletedAlbumIds`, `relations` / `deletedRelationIds`, `persons` / `deletedPersonIds`, `faceCrops` / `deletedFaceCropIds`, `memories` / `deletedMemoryIds`, `assetFaceLinks` / `clearedAssetFaceIds`.
- **People alias resolution:** `verifiedType == 1` (verified named), `2` (unverified cluster), `-2` (merged alias with `mergeTargetRef.recordName` -> `mergeTargetId`).

---

### Op 13: Library & Smart Album Counts (`records_query_counts`)

- **Source references:** `app/.../ICloudLibraryMetaFetcher.kt` (`fetchLibraryPhotoCount`, `fetchSmartAlbumCounts`, `parseHyperionCountMapResponse`), `app/.../ICloudLibraryMetaFetcherTest.kt`.
- **Verb & Endpoint suffix:**
  - Primary: `POST {photosBaseURL("internal/records/query/batch")}` with `{"batch": [<queryObj>]}`.
  - Fallback: `POST {photosBaseURL("records/query")}` with `<queryObj>`.
- **Body shape (`<queryObj>`):**
  ```json
  {
    "resultsLimit": 50,
    "zoneWide": true,
    "zoneID": { "zoneName": "PrimarySync" },
    "query": {
      "recordType": "HyperionIndexCountLookup",
      "filterBy": [{
        "fieldName": "indexCountID",
        "comparator": "IN",
        "fieldValue": { "type": "STRING_LIST", "value": ["CPLAssetByAssetDateWithoutHiddenOrDeleted", "..."] }
      }]
    }
  }
  ```
  - **Note:** `ICloudLibraryMetaFetcher.kt` sends `Content-Type: text/plain;charset=UTF-8` and `resultsLimit: 1` for single-count lookup (Hyperion batch allows `resultsLimit: 1`, unlike standard asset queries).
- **Headers & Credential scope:** Session API headers, `RequestScope::Session(Region)`.
- **Response fields:** `batch[].records[]` (or top-level `records[]`) with `fields.indexCountID.value` (or `recordName`) and `fields.itemCount.value` (int).

---

### Op 14: Signed CDN Media Download (`cdn_media_download`)

- **Source references:** `go-core/url_guard.go` (`hardenedCDNCheckRedirect`), `go-core/security_hardening_test.go` (`TestSessionRedirectStripsCookiesOnCDNAndBlocksUntrustedTargets`), `app/.../ICloudPhotoCoil.kt` (`ICloudHeaderInterceptor`, `ImageLoadFailure`, `URL_MAX_AGE_MS`), `docs/PITFALLS.md` §3 & §9.10, `docs/AGENTS.md` §4.4 & §6.7.5b.
- **Verb & Endpoint:** `GET {downloadURL}` on `https://cvws.icloud-content.com[.cn]/...` (optional `Range` header for partial reads/streaming; **Prior Observation:** `HEAD` returns `501`).
- **Headers:** **MUST NOT** send `Cookie`, `Origin`, or `Referer` (`docs/PITFALLS.md` §9.10: sending `Origin` causes CDN HTTP `503 Bad Gateway`).
- **Credential scope:** `RequestScope::CookieFree`.
- **Lifetime & Refresh (Prior Observation + Verified):**
  - Observed signed URL lifetime: ~15–18 minutes (206 at 882s, 410 at 1065s). Signatures are bound to the record, **not** the session generation.
  - Proactive refresh threshold: `12 minutes` (`URL_MAX_AGE_MS = 12 * 60 * 1000`).
  - Stale URL failure: HTTP `403` or `410` -> re-mint via Op 5 (`records/lookup`), **never** rebuild the iCloud session.
  - Magic-byte guard (`docs/AGENTS.md` §6.7.5b): CDN occasionally returns HTTP `200` with an HTML/XML error body when a signature is invalid; preview/media downloaders must validate container magic bytes (JPEG/PNG/GIF/WebP/`ftyp`) before caching as valid media.
  - Video thumbnail rule (`docs/AGENTS.md` §6.7.5c): for `VIDEO` and `LIVE_PHOTO`, thumbnail requests must **only** use `thumbUrl` and must never fall back to `medUrl`/`originalUrl` (which contain video container bytes for videos).

---

## 3. Data Model, Field Normalization & Edge-Case Semantics

### 3.1 Timestamp Units

| Field | CloudKit Type | Unit & Normalization | Source |
| --- | --- | --- | --- |
| `CPLAsset.assetDate` | `TIMESTAMP` (int64) | Epoch milliseconds. If `0`/absent, fallback to `addedDate`; if still `0`, keep `0` (**never** `now()`, to keep sort order stable — `go-core/photos.go`, `PhotoRepository.kt`). | Verified |
| `CPLAsset.addedDate` | `TIMESTAMP` (int64) | Epoch milliseconds. | Verified |
| `CPLAsset.dateExpunged` | `TIMESTAMP` (int64) | Epoch milliseconds (~30 days after soft-delete). | Verified |
| `CPLMemory.createDate` | `TIMESTAMP` (int64) | Epoch milliseconds (field is `createDate`, not `creationDate`). | Verified |
| `CPLAsset.locationEnc` `timestamp` | Binary plist `<date>` | CoreLocation timestamp (`time.Time` UTC), not string. | Verified |
| `mediaMetaDataEnc` `DateTimeOriginal` | String | Verbatim EXIF string (e.g. `"2026:10:21 11:03:54"`), no timezone invented. | Verified |

### 3.2 Media Types & Video / Live Photo Relationship

**Verified (`go-core/photos.go` `parseRecordsWithOptions`, `go-core/photos_mediatype_test.go`):**

When a `CPLAsset` pairs with a `CPLMaster`:
1. Start with default `mediaType = "IMAGE"`.
2. Let `lowerItemType = strings.ToLower(master.itemType)`.
3. **Video check FIRST** (strict precedence over Live Photo): if `lowerItemType` contains `"movie"`, `"video"`, or `"mp4"`, **or** `asset.duration > 0` -> `mediaType = "VIDEO"`.
   - Note: `com.apple.quicktime-movie` matches `"movie"`.
   - Even if a video carries `resOriginalVidComplRes`, it **must** remain `"VIDEO"` (its `videoComplUrl` is preserved as data, not a type signal).
4. **Live Photo check SECOND**: else if `master.resOriginalVidComplRes.downloadURL != ""` -> `mediaType = "LIVE_PHOTO"`.
   - `videoComplUrl` holds the paired `.mov` signed URL; `videoComplSize` holds `resOriginalVidComplRes.size`.
5. **Unpaired `CPLAsset` (no matching `CPLMaster` in batch)**:
   - If `duration > 0` -> `mediaType = "VIDEO"`.
   - Else -> `mediaType = ""` (signals "unknown, preserve existing DB `mediaType` on merge").

### 3.3 Orientation

- **Verified (`go-core/photos.go` `defaultDesiredKeys`):** Go requests both `orientation` (`CPLAsset`) and `originalOrientation` (`CPLMaster`) in `defaultDesiredKeys`.
- **Gap / Open Question:** Go's `PhotoItem` struct does **not** currently expose `orientation` or `originalOrientation`, even though they are requested over the wire. Prior observation (`docs/REFERENCE.md` §2A.1, `app/.../PhotoExif.kt`) indicates EXIF orientation values `1..8` (default `1`), while CloudKit JPEG derivatives (`resJPEGThumbRes`, `resJPEGMedRes`) are pre-rotated upright.
- **Proposal (Rust Target):** Expose `orientation: Option<u8>` (1..=8) on the normalized asset model if needed by download/transcoding callers, while preserving `width`/`height` fallback (`resOriginalWidth/Height`, else `resJPEGMedWidth/Height`).

### 3.4 Filename & Encrypted String Decoding

**Verified (`go-core/photos.go` `decodeFilename`, `go-core/photos_collections.go`, `go-core/photos_people_memories.go`):**
- CloudKit PCS automatically decrypts `ENCRYPTED_BYTES` fields (`filenameEnc`, `albumNameEnc`, `importedByBundleIdentifierEnc`, `displayName`, `personFullNameEnc`, `title`, `subtitle`) into Base64-encoded UTF-8 plaintext.
- Decoding rule:
  1. If empty -> return fallback (`rec.RecordName` for `filenameEnc`, `""` for album/person/memory text).
  2. Attempt standard Base64 decode (`base64.StdEncoding`).
  3. On decode error -> return raw string as-is (defensive fallback).
  4. **Proposal (Rust Target):** Reject or sanitize invalid UTF-8 sequences via lossy UTF-8 conversion and never allow path separators from filenames to be used unsanitized as filesystem paths.

### 3.5 Missing / Unknown Fields, Duplicate IDs, Hidden / Deleted, Unpaired Masters, Tombstones

| Case | Verified Go/Kotlin Behavior | Proposal / Rust Notes |
| --- | --- | --- |
| **Missing optional fields** | `CKField` helpers return zero values (`""`, `0`, `false`, empty `CKResource`). `assetDate == 0` falls back to `addedDate` then `0`; `width == 0` falls back to `resJPEGMedWidth`/`Height`; `size == 0` falls back to `med.Size`. | Keep explicit `Option<T>` in Rust for URLs, dimensions, GPS, and EXIF so absence is distinguishable from `0`. |
| **Unknown fields / unknown field types** | Extra fields in `record.fields` are ignored. `CKField.AsInt64()` accepts JSON int or float; `AsBool()` accepts bool or non-zero int64; `AsString()` unmarshals string or trims quotes; `AsMasterRef()` accepts `{"recordName": "..."}` or bare string. | Ignore unknown keys/record types cleanly; log nothing containing payload data. Reject structurally invalid non-object `records` or malformed JSON with `ErrorCode::Parse`. |
| **Duplicate IDs** | `FetchPhotoAlbums` deduplicates by `seen[rec.RecordName]`. Multiple `CPLAsset`s legitimately share one `masterId` (`docs/PITFALLS.md` §19); primary key is always `assetId` (`CPLAsset.recordName`), never `masterId`. Duplicate `CPLAsset`s in one page are not deduped in Go `parseRecords`. | Preserve `assetId` as primary key; map 1-to-many `masterId -> [assetId]` when writing back refreshed URLs. Deduplicating identical `assetId` within a page (last-write-wins or first-seen) is a recommended Rust invariant. |
| **Hidden (`isHidden`)** | `CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted` excludes hidden assets server-side. If present in changes or `CPLAssetAndMasterHiddenByAssetDate`, `isHidden` is parsed via `AsBool()` (handles `1`/`true`). | Same. |
| **Deleted / Expunged / Tombstones** | Two-stage deletion: Stage 1 sets `isDeleted = 1` (record still exists ~30 days; omitted from live query view; **no** tombstone in `/records/changes`). Stage 2 sets `isExpunged = 1` or `deleted: true` tombstone. In `parseRecords(includeSoftDeleted=false)`, any record with `rec.Deleted \|\| isExpunged == 1 \|\| isDeleted == 1` is excluded from `photos[]` and both `rec.RecordName` and `masterRef` (if present) are appended to `deletedIds[]`. In `FetchRecentlyDeletedPhotos` (`includeSoftDeleted=true`), `isDeleted == 1` stays in `photos[]` while `rec.Deleted \|\| isExpunged == 1` goes to `deletedIds[]`. | Same; deduplicate `deletedIds` in Rust. |
| **Unpaired `CPLMaster` (orphan)** | **Dropped** (`TestOrphanMastersNotAdded`). Never fabricated into a photo, because trashed/hidden masters linger in CloudKit. | Same (hard invariant). |
| **Unpaired `CPLAsset`** | Emitted with `filename = asset.recordName`, `mediaType = "VIDEO"` (if `duration > 0`) else `""`, empty URLs. Repository merges with existing row (`mergeWithExistingAssets`). | Same; model `MasterPayload` as `Option<MasterMetadata>` in Rust so partial asset updates cannot clobber master fields. |

---

## 4. Archived & Proprietary Binary Formats (Sourced Only)

All formats below are sourced from existing Go parsers/tests and `docs/REFERENCE.md`:

1. **`CPLMaster.mediaMetaDataEnc`** (`go-core/metadata.go`, `go-core/metadata_test.go`, `docs/REFERENCE.md` §2A.2):
   - Base64-encoded Apple binary plist (`bplist00` magic required).
   - Top-level `CGImageProperties` dictionary with `{TIFF}`/`TIFF`, `{Exif}`/`Exif`, `{GPS}`/`GPS`, `{PNG}`/`PNG` sub-dictionaries.
   - `ISOSpeedRatings` may be a single-element array `[64]` or scalar.
   - GPS hemisphere signs: `LatitudeRef == "S"` negates positive `Latitude`; `LongitudeRef == "W"` negates positive `Longitude`.
   - Prior observation (`docs/AGENTS.md` §4.9): for videos, `mediaMetaDataType` may be `"AVAssetProxy"` instead of `"CGImageProperties"` (not decoded for EXIF).
2. **`CPLAsset.locationEnc`** (`go-core/location_enc.go`, `go-core/location_enc_test.go`):
   - Base64-encoded binary plist (`bplist00`) representing serialized `CLLocation` with 8 keys: `lat`, `lon`, `alt`, `course`, `speed`, `horzAcc`, `vertAcc`, `timestamp` (plist `<date>`).
   - Parser accepts `lat`/`latitude` and `lon`/`longitude`, rejects NaN/Inf, `(0.0, 0.0)`, and out-of-range WGS-84 coordinates (`lat` outside `[-90, 90]`, `lon` outside `[-180, 180]`).
3. **`CPLAsset.faces`** (`go-core/photos_people_memories.go` `decodeAssetFacesPersonUUIDs`, `docs/REFERENCE.md` §2B.3):
   - Legacy PCS-decrypted Base64 protobuf: repeated field 2 length-delimited submessage containing field 1 string (`personUUID`).
4. **`CPLAsset.resComputeStateData`** (Prior Observation, `docs/REFERENCE.md` §2B.3):
   - New iOS 18+ face/pet compute index stored as an `ASSETID` whose downloaded bytes start with `41454131` (`AEA1`, Apple Encrypted Archive) with domain `"com.apple.photos.backend.client-side-encryption."`. End-to-end encrypted; **not decryptable** by third-party web clients.
5. **`CPLPerson.detectionTypeEnc`** (`go-core/photos_people_memories.go` `decodePlistInt64`):
   - Base64-encoded binary plist integer (`0` = legacy/unspecified, `1` = human, `>= 2` = pet).
6. **`CPLMemory.assetList`** (`go-core/photos_people_memories.go` `decodeMemoryAssetList`):
   - Base64-encoded protobuf: repeated field 1 entry containing field 1 (`assetId` string), field 2 flags submessage (varints: field 1 `isRepresentative`, field 2 `isCurated`, field 3 `isKeyAsset`), and field 4 (`masterId` string).
7. **`CPLMemory.graphData`** (`go-core/photos_people_memories.go` `decodeMemoryGraphData`):
   - Base64-encoded `bplist00` `NSKeyedArchiver` archive (`$top.root` + `$objects[]`), resolving `storyTitleCategory`, `storyColorGradeCategory`, and `info.keyAssetUUID`. No pre-rendered MP4 video is provided by CloudKit (`docs/REFERENCE.md` §2B.4).

---

## 5. Error Classification, Stale Links & Continuation Behavior

### 5.1 HTTP Status & Structured Error Mapping

**Verified (`rust-core/crates/icloud-types/src/lib.rs` `classify_http_status`, `go-core/errors.go`, `go-core/errors_test.go`, `app/.../PhotoRepository.kt` `classifyCoreResponse`):**

| Signal | ErrorCode | Required Caller Action |
| --- | --- | --- |
| CloudKit API HTTP `401` or `421` | `AUTH_EXPIRED` | Session expired or misrouted. Do **not** retry same cursor blindly; re-validate / re-authenticate session (and discard dead `continuationMarker`). |
| CloudKit API HTTP `404` | `NOT_FOUND` | Record or endpoint missing; do not rebuild session. |
| CloudKit API HTTP `408` or `504` | `TIMEOUT` | Transient timeout; retry with backoff against same cursor. |
| CloudKit API HTTP `429` | `RATE_LIMITED` | Throttled; retry with backoff (honoring `retryAfter` if present), **never** rebuild session. |
| CloudKit API HTTP `507` | `QUOTA_EXCEEDED` | Storage full (primarily write-path). |
| CloudKit API HTTP `400` (`BAD_REQUEST`) | `UNKNOWN` (Go) / `PARSE` or `UNKNOWN` (Rust) | E.g., `resultsLimit <= 1`, invalid/expired cursor or `syncToken`, or unqueryable recordType. Inspect structured `serverErrorCode` / `reason` without leaking raw Apple text to UI. |
| CloudKit API HTTP `200` + missing `PrimarySync` | `ZONE_MISSING` | Account has no active Photos `PrimarySync` zone. |
| CDN signed URL HTTP `403` or `410` | N/A (media layer) | Signed `downloadURL` expired (~15–18 min lifetime). Re-mint via `records/lookup` (Op 5), **never** rebuild session. |
| CDN signed URL HTTP `503` | N/A (media layer) | Often caused by accidentally sending `Origin`/`Referer`/`Cookie` to CDN (`docs/PITFALLS.md` §9.10). Enforce `CookieFree`. |
| URL policy rejection (HTTP scheme, untrusted host, cross-region) | `POLICY_VIOLATION` | Fail closed before network I/O (`icloud-policy`). |

- **Hard Rule (Verified, `docs/AGENTS.md` §7.1, `icloud-types` tests):** Never infer `AUTH_EXPIRED` by substring-matching `"401"` or `"421"` against raw JSON bodies, because Base64 `continuationMarker` / `syncToken` strings randomly contain those digits.
- **Hard Rule (Authority: `docs/RUST_SUITE.md`):** Never surface raw Apple response bodies, signed URLs, or cookies in UI strings or logs; map to stable English `ErrorCode::message()`.

### 5.2 Per-Record Errors Despite HTTP 200

- **Verified on `/records/modify` (`go-core/photos_collections.go` `ckModifyOperations`), Proposal on `/records/lookup`:**
  CloudKit may return HTTP `200` with individual items in `records[]` containing `serverErrorCode` (e.g., `"NOT_FOUND"`, `"ACCESS_DENIED"`, `"CONFLICT"`) and `reason` instead of `fields`.
- Go's read-only `RefreshAssetUrls` does **not** currently check `rec.ServerErrorCode`, silently inserting empty URLs for missing masters.
- **Proposal (Rust Target):** Parse `serverErrorCode` on every `CKRecord` in `records/lookup` responses and report per-record errors separately (e.g., `missing_or_failed: Vec<RecordError>`) while still returning valid records in the same batch.

### 5.3 Bounded Pagination & Cursor Loop Detection

| Operation | Verified Go Behavior | Proposal (Rust Target) |
| --- | --- | --- |
| `FetchPhotoAlbums` | Bounded at `maxAlbumQueryPages = 25`; breaks on `next == "" \|\| next == prev`. | Enforce `max_pages` (default 50) + **visited-cursor set** (detects A->B->A cycles, not just A->A). |
| `FetchRecentlyDeleted` | **Unbounded `for {}` loop**, no cursor-repeat check (`go-core/photos.go`). | Enforce caller-configured `max_pages` (e.g., 100) + visited-cursor set; return structured truncation/loop error rather than spinning forever. |
| `FetchPhotoPage` / `FetchAlbumAssets` / `FetchSmartAlbumPage` | Single-page API; caller drives loop (`PhotoCollectionsRepo` checks `next != cursor`). | Keep single-page API + provide bounded pager helper with `max_pages`, `results_limit` clamped to `2..=200`, and visited-cursor cycle detection. |
| `FetchChanges` / `FetchCollectionsChangesPage` | Single-page API returning `syncToken` + `moreComing`. | Provide bounded delta loop with `max_pages` and `next_sync_token == prev_sync_token && more_coming` stall detection. |
| Response body size | `FetchPhotoPage` uses unbounded `io.ReadAll` in Go (`url_guard.go` has `readBoundedBody` for errors/icons only). | Enforce explicit per-response byte cap in Rust transport (e.g., 8–16 MiB for JSON CloudKit pages). |

---

## 6. Open Questions & Unverified Areas

1. **Live Apple Schema Drift:** All CloudKit record types (`CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted`, `CPLAlbumByPositionLive`, `CPLContainerRelationLiveByAssetDate`, `HyperionIndexCountLookup`, etc.) and query parameters (`clientBuildNumber=2422Hotfix23`) are undocumented Apple web APIs and unverified against live servers in this task.
2. **Advanced Data Protection (ADP):** Compatibility when ADP is enabled (with or without "Access iCloud Data on the Web") is unverified (`docs/RUST_SUITE.md`, `docs/PRIVACY.md`).
3. **Orientation Exposure:** Go requests `orientation` and `originalOrientation` in `defaultDesiredKeys` but drops them during `parseRecords`. Confirm during Rust Photos UI integration whether original HEIC/JPEG downloads or viewer geometry need `CPLMaster.originalOrientation` / `CPLAsset.orientation`.
4. **Shared Libraries / Shared Albums:** Only `PrimarySync` private database is covered by existing Go/Kotlin code; `sharedlibrary` and `sharedstreams` are not mapped.
5. **Invalid Cursor / Expired `syncToken` Exact Error Payloads:** Exact CloudKit `serverErrorCode` strings for expired `continuationMarker` vs expired `syncToken` (e.g. `BAD_REQUEST` vs `ZONE_NOT_FOUND` vs `CHANGE_TOKEN_EXPIRED`) are **not** covered by existing Go unit tests and are marked as `proposal` fixtures pending future disposable-account verification.
6. **Burst Stacks:** Prior observation (`docs/REFERENCE.md` §2B.1) indicates `CPLAssetAndMasterInBurstByAssetDate` requires a `burstId` parameter and no full-list burst query was found.
