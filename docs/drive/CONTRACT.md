# iCloud Drive Read-Only Protocol Contract (Offline Specification)

- **Contract Version:** `1.0.0`
- **Source Checkout SHA:** `aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`
- **Plan Reference:** `docs/stage2/photos-drive-plan.md` (`799272fb107933826866f02e4caf4bb0d5dea51c`)
- **Scope:** Read-only iCloud Drive browsing, node metadata lookup, and bounded private-cache file download/preview.
- **License & Attribution:** Derived solely from static GPL-3.0 sources in this repository (`LICENSE`; fork baseline `5f28820f41adb853dae2dace4506d23a97138bd2`).

> **Synthetic Evidence & Live-Compatibility Notice**
> - All fixtures in `docs/drive/fixtures/` are **synthetic** (fake IDs, fake DSIDs, fake signatures, fake hosts/paths within RFC/trusted test shapes). No real Apple Account, cookies, tokens, personal files, or live Apple/iCloud requests were used.
> - **Live Apple compatibility is unverified.** Passing the offline validator proves schema, policy, and adversarial-handling consistency against this contract — **not** current Apple server behavior.
> - **Unconfirmed protocol semantics are explicitly marked `UNKNOWN` and disabled** (fail-closed) rather than guessed.

---

## 1. Evidence Classification Legend

Every protocol claim in this contract and in [manifest.json](manifest.json) is tagged with one of four provenance classes and pinned to `path:start-end@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`:

| Tag | Meaning |
| --- | --- |
| `compatibility_verified` | Source-level evidence traced directly to static Go (`go-core/`), Kotlin (`app/`), or Rust (`rust-core/`) parser/transport code and unit tests in this checkout. |
| `prior_observation` | Documented in `docs/REFERENCE.md` §5 from earlier probe runs in this repository, not re-verified against live Apple endpoints. |
| `proposal` | Target Rust/Android security hardening, bounded limit, or fail-closed error semantics that extends or tightens legacy Go/Kotlin behavior. |
| `unknown_disabled` | Protocol behavior not established by static sources; operation or sub-feature MUST remain disabled (fail-closed) until verified separately. |

---

## 2. Architecture, Regions, Allowlist, and Credential Scopes

### 2.1 Explicit Region Selection & Host Allowlist

Confirmed in `rust-core/crates/icloud-types/src/lib.rs:5-18@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `rust-core/crates/icloud-policy/src/lib.rs:9-16,184-239@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, and `go-core/session.go:18-27,108-120@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`:

| Region (`icloud_types::Region`) | Setup Base URL | `Origin` Header | `Referer` Header | Allowed `Session(Region)` Host Suffix | Allowed CDN Host Suffix (`CookieFree`) |
| --- | --- | --- | --- | --- | --- |
| `Global` | `https://setup.icloud.com` | `https://www.icloud.com` | `https://www.icloud.com/` | `icloud.com` | `icloud-content.com` |
| `MainlandChina` | `https://setup.icloud.com.cn` | `https://www.icloud.com.cn` | `https://www.icloud.com.cn/` | `icloud.com.cn` | `icloud-content.com.cn` |

- **Allowlist (`compatibility_verified`):** `TRUSTED_SUFFIXES` in `rust-core/crates/icloud-policy/src/lib.rs:9-16@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` (`icloud.com`, `icloud.com.cn`, `icloud-content.com`, `icloud-content.com.cn`, `apple.com`, `mzstatic.com`). Drive MUST NOT widen this allowlist.
- **Port & Scheme (`compatibility_verified`):** HTTPS on port `443` only; no userinfo (`@`), no fragments (`#`), no non-ASCII or percent-encoded hostnames, no control/whitespace/backslash characters (`rust-core/crates/icloud-policy/src/lib.rs:146-210@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).
- **Redirect Policy (`compatibility_verified`):** Maximum `5` redirects (`MAX_REDIRECTS = 5`, `rust-core/crates/icloud-policy/src/lib.rs:8,113-138@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/url_guard.go:15,127-177@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`). Cross-origin redirects permanently downgrade `Session(Region)` to `CookieFree` and strip `Cookie`, `Origin`, and `Referer`.
- **No Silent Region Failover (`proposal`):** Legacy Go `Session.ValidateSession()` (`go-core/account.go:128-159@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`) silently flips `Global <-> MainlandChina` on failure. Rust Drive MUST NOT silently switch regions; cross-region URLs fail closed with `PolicyViolation(WrongRegion)` (`rust-core/crates/icloud-session/src/endpoints.rs:199-203@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).
- **No Production Test-Host Bypass (`proposal`):** Legacy Go `validateAppleURL()` (`go-core/url_guard.go:71-90@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`) accepts arbitrary `extraBaseURLs` for `httptest`. Rust Drive MUST NOT allow arbitrary host overrides in production builds (`docs/RUST_SUITE.md:45-48@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).

### 2.2 Session Isolation & Service Scoping

- **App-Private Isolation (`proposal`):** Drive runs in its own Android application (`app.acloudroid.suite.drive`) with its own Keystore alias, session owner, generation counter, cookie store, and private staging directory. Drive MUST NOT receive Photos-specific scope, cookies, handles, or path permits (`docs/RUST_SUITE.md:10-15,52-60@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).
- **No Global Session (`proposal`):** Legacy Go uses process-global `currentSession` (`go-core/session.go:71-78@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`). Rust Drive receives explicit owned/scoped session and transport handles.
- **Apple Session Scope Reality (`compatibility_verified` / `proposal`):** Apple web sessions grant broad account access. Local app permissions or Rust service scopes MUST NOT be presented as Apple-issued service-level authorization (`docs/RUST_SUITE.md:57-59@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).

---

## 3. Master Evidence Table (Read-Only Operations)

All source references below are pinned to commit `aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`.

| Operation ID | Service / Discovery | Method & Endpoint | Request Body / Query | Auth Scope & Headers | Response Shape & Key Fields | Error / Edge Semantics | Provenance (`path:lines@SHA`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `session_validate` | `setup` (`Region::setup_url()`) -> discovers `webservices.drivews.url` and `webservices.docws.url` | `POST /setup/ws/1/validate?clientBuildNumber=2422Hotfix23&clientMasteringNumber=2422Hotfix23&clientId={uuid}&clientVersion=2.1` | `{}` | `Session(Region)`; `Origin`, `Referer`, `Cookie`, `Content-Type: application/json`, `User-Agent`, `Accept: */*` | `dsInfo.dsid`, `dsInfo.hsaVersion`, `webservices.drivews.{url,status}`, `webservices.docws.{url,status}`, `pcsRequired`, `trustTokens[]`. Strip trailing `/` and `:443`. | `401`/`421` -> `AUTH_EXPIRED`; `status == "inactive"` or missing URL -> endpoint `None`; cross-region URL -> `POLICY_VIOLATION(WrongRegion)`. | `go-core/account.go:14-101,168-216@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/drive_test.go:175-196@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `rust-core/crates/icloud-session/src/endpoints.rs:64-216@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` |
| `list_folder` | `drivews` (`ServiceEndpoints.drive`) | `POST {drivews}/retrieveItemDetailsInFolders` (NO `/ws/com.apple.CloudDocs/` prefix; NO query params) | **Bare JSON array:** `[{"drivewsid":"<full_id>","partialData":false,"includeHierarchy":false}]`. Default root: `"FOLDER::com.apple.CloudDocs::root"`. | `Session(Region)`; `Origin`, `Referer`, `Cookie`, `Content-Type: application/json` | Top-level JSON array `[{"drivewsid", "docwsid", "zone", "type", "etag", "directChildrenCount", "items": [DriveItem...]}]` (Go also tolerates top-level single object `{...}`). | Bare `"root"` -> HTTP 400 (`prior_observation`); `401`/`421` -> `AUTH_EXPIRED`; `404` -> `NOT_FOUND`; empty `items: []` -> valid empty folder (`ok`); missing `drivewsid` on child -> dropped/invalid. | `go-core/drive.go:13-147@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/drive_test.go:12-173@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `app/src/main/java/app/acloudroid/qwq/feature/drive/data/DriveItemMapper.kt:41-61,150-200@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `docs/REFERENCE.md:465-499@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` |
| `retrieve_item_details` | `drivews` (`ServiceEndpoints.drive`) | `POST {drivews}/retrieveItemDetails` | **Wrapped object:** `{"items":[{"drivewsid":"<full_id>","partialData":false,"includeHierarchy":false}]}` (bare array causes HTTP 400!). | `Session(Region)`; `Origin`, `Referer`, `Cookie`, `Content-Type: application/json` | Wrapped object `{"items":[DriveItem]}` containing metadata for one node without children (includes `etag`, `directChildrenCount`, `size`, timestamps). | HTTP 200 with `{"items":[]}` -> `NOT_FOUND` (deleted/missing node); `401`/`421` -> `AUTH_EXPIRED`; malformed JSON -> `PARSE`. | `go-core/drive_node.go:11-125@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/drive_node_test.go:15-137@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `app/src/main/java/app/acloudroid/qwq/feature/drive/data/DriveItemMapper.kt:125-148@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `app/src/test/java/app/acloudroid/qwq/feature/drive/data/DriveSingleItemParseTest.kt:27-115@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `docs/REFERENCE.md:571-583@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` |
| `retrieve_download_url` | `docws` (`ServiceEndpoints.docs`) | `GET {docws}/ws/{zone}/download/by_id?document_id={bare_docwsid}` (URL-escaped zone & query) | Empty body (`http.NoBody`). Zone extracted from `FILE::<zone>::<uuid>` (default `com.apple.CloudDocs`); `document_id` is bare UUID after last `::`. | `Session(Region)`; `Origin`, `Referer`, `Cookie` (no `Content-Type`) | `{"document_id", "item_id", "owner_dsid", "data_token":{"url":...}, "thumbnail_token":{"url":...}, "double_etag"?}`. Descriptor is **internal-only**. | HTTP 200 with missing/empty `data_token.url` -> `NOT_FOUND` (e.g. iWork bundle/placeholder); wrong zone -> HTTP 404; `401`/`421` -> `AUTH_EXPIRED`. | `go-core/drive_download.go:84-194,380-412@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/drive_download_test.go:29-151@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `docs/REFERENCE.md:501-525@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` |
| `cdn_download` | Signed CDN URL from `data_token.url` (`cvws.icloud-content.com[.cn]`) | `GET {signed_url}` | Empty body. Optional `Range: bytes={offset}-` ONLY when resume semantics are validated. | **`CookieFree` ONLY.** MUST NOT send `Cookie`, `Origin`, `Referer`, `Authorization`, or `X-Apple-*` (sending `Origin`/`Referer` causes HTTP 503!). | Raw byte stream. HTTP `200` (fresh) or `206` (range with `Content-Range`). Optional `Content-Length`, `Content-Type`, `ETag`. | `200` on a resumed (`Range`) request -> REFUSED (never append); `416` -> `RANGE_NOT_SATISFIABLE` (restart from 0); malformed `Content-Range` -> `PARSE`; stale `ETag`/`412` -> `STALE_VALIDATOR`; `404`/`410` -> `NOT_FOUND`; redirect to untrusted host/HTTP downgrade -> `POLICY_VIOLATION`. | `go-core/drive_download.go:203-360@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/drive_download_test.go:155-351@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/url_guard.go:155-177@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `docs/REFERENCE.md:800-803@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` |
| `fetch_app_icon` *(optional)* | `drivews` icon URL from `APP_LIBRARY.icons[]` (`/getIcons?id=<zone>&field=...`) | `GET {icon_url}` | Empty body. | `Session(Region)` initially; cross-origin redirect to `cvws.icloud-content.com[.cn]` MUST downgrade to `CookieFree` and strip `Cookie`/`Origin`/`Referer`. | Image bytes (bounded to `<= 16 MiB` in Go `maxDriveIconBytes`; Rust target SHOULD cap icons much lower, e.g. `<= 1 MiB`). | Untrusted host, HTTP scheme, userinfo, or oversized response -> `POLICY_VIOLATION` / `LIMIT_EXCEEDED`. | `go-core/drive.go:162-247@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/url_guard.go:13,71-152@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/security_hardening_test.go:108-160@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `app/src/main/java/app/acloudroid/qwq/feature/drive/data/image/DriveIconFetcher.kt:24-187@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` |

---

## 4. Identifiers, Node Kinds, Metadata, and Normalization Rules

### 4.1 `drivewsid`, `docwsid`, `zone`, and `parentId`

- **Format (`compatibility_verified`):** `<TYPE>::<zone>::<docwsid>` (`docs/REFERENCE.md:420-435@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `app/src/main/java/app/acloudroid/qwq/feature/drive/data/db/DriveItemEntity.kt:28-38@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).
  - Root container: `FOLDER::com.apple.CloudDocs::root` (`docwsid = "root"`, `zone = "com.apple.CloudDocs"`).
  - User folder: `FOLDER::com.apple.CloudDocs::<UUID>`.
  - User file: `FILE::com.apple.CloudDocs::<UUID>`.
  - App library container: `FOLDER::<app.container.zone>::documents` (`docwsid = "documents"`, `type = "APP_LIBRARY"`).
- **Primary Key (`compatibility_verified`):** `drivewsid` is the ONLY unique node identifier across an account. `docwsid` collides across every `APP_LIBRARY` (`"documents"` in all of them) (`app/src/main/java/app/acloudroid/qwq/feature/drive/data/db/DriveItemEntity.kt:9-14@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `app/src/test/java/app/acloudroid/qwq/data/DriveItemMapperTest.kt:93-108@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).
- **`parentId` Fallback (`compatibility_verified`):** `parentId` is a full `drivewsid`. If a child in `list_folder` omits `parentId`, normalize it to the queried `parent_folder_id` (`app/src/main/java/app/acloudroid/qwq/feature/drive/data/DriveItemMapper.kt:44-47,161-163@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `app/src/test/java/app/acloudroid/qwq/data/DriveItemMapperTest.kt:110-119@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).
- **Cycle & Mismatch Guard (`proposal`):** Reject any node where `drivewsid == parent_id` (self-cycle) or where `parent_id` conflicts with the queried folder in a way that introduces a parent cycle.

### 4.2 Node Kinds (`type` -> `DriveItemKind`)

- **No `bundleType` (`prior_observation` / `compatibility_verified`):** Live responses have no `bundleType` field (`docs/REFERENCE.md:396-418@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `app/src/main/java/app/acloudroid/qwq/feature/drive/data/DriveItemMapper.kt:32-34@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`). `type` is authoritative.
- **Mapping to Minimum Common Domain (`proposal`):**

| Wire `type` | Domain `kind` | `is_container` | `is_downloadable` | `is_app_library` | Notes |
| --- | --- | --- | --- | --- | --- |
| `"FILE"` | `"file"` | `false` | `true` | `false` | Downloadable file (still subject to `data_token.url` presence) |
| `"FOLDER"` | `"fldr"` | `true` | `false` | `false` | Standard descendable folder |
| `"APP_LIBRARY"` | `"fldr"` | `true` | `false` | `true` | App document container in app-specific zone; descendable, never directly downloadable |
| Any other / missing | `"unsupported"` | `false` | `false` | `false` | **Proposal hardening:** Legacy Kotlin defaulted blank `type` to `FILE` (`app/src/main/java/app/acloudroid/qwq/feature/drive/data/DriveItemMapper.kt:165-166@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`). Rust MUST map missing/unknown `type` to `"unsupported"` (fail-closed, non-downloadable, non-descendable). |

### 4.3 Display Names (NEVER Filesystem Paths)

- **Display-Only Invariant (`proposal`):** `name` and `extension` are untrusted remote strings. They MUST ONLY be rendered for display (`display_name`) and MUST NEVER be interpolated into filesystem paths, temp file names, or shell/URI arguments.
- **Extension Rendering (`compatibility_verified`):** Wire `name` on `FILE` nodes often omits the extension while `extension` holds it without a leading dot (e.g. `name: "Quarterly"`, `extension: "pdf"` -> `display_name: "Quarterly.pdf"`). If `name` already ends with `.{extension}` (case-insensitive), do not duplicate it (`app/src/main/java/app/acloudroid/qwq/feature/drive/data/db/DriveItemEntity.kt:79-89@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).
- **Same-Name Collisions (`proposal`):** Multiple entries in the same folder may share an identical `display_name` with distinct `DriveNodeId`s. Both MUST be preserved and addressed solely by `DriveNodeId`.
- **Adversarial Characters (`proposal`):** Unicode (CJK, emoji, combining marks, RTL overrides), path separators (`/`, `\`), `..`, absolute paths, and control characters in `name` MUST NOT crash normalization or escape staging directories. Control characters (including NUL `\u0000`) SHOULD be stripped or replaced in display sanitization, and staging files MUST use opaque single-use lease IDs generated by Kotlin private storage.

### 4.4 Timestamps, Sizes, Versions, and MIME Types

- **Timestamps (`compatibility_verified`):** `dateCreated`, `dateModified`, `dateChanged` are **ISO-8601 UTC strings** (e.g. `"2026-04-06T13:25:03Z"`), NOT epoch milliseconds like Photos (`docs/REFERENCE.md:451-452@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `app/src/main/java/app/acloudroid/qwq/feature/drive/data/DriveItemMapper.kt:35-38@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`). Preserve validated ISO-8601 strings or `null` when absent.
- **Sizes (`compatibility_verified` / `proposal`):** Wire `size` is optional (absent on folders). On files, `size` MUST be a non-negative integer within `0..=i64::MAX` (and below configured download byte caps). Negative sizes (e.g. `-1`), floating-point numbers, strings, or 64-bit integer overflows MUST fail closed with `PARSE`.
- **Version (`compatibility_verified`):** Wire `etag` (opaque string, e.g. `"gqp::gm9"`, `"npq"`) maps to optional `version` (`Option<String>`). Missing `etag` is `null`, not an error (`app/src/test/java/app/acloudroid/qwq/feature/drive/data/DriveSingleItemParseTest.kt:78-84@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`).
- **MIME Type (`compatibility_verified` / `proposal`):** `drivews` does not return a `mimeType` field in `DriveItem`. Optional `mime_type` may be derived best-effort from `extension` (`app/src/main/java/app/acloudroid/qwq/feature/drive/data/DriveDownloader.kt:525-549@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`), defaulting to `"application/octet-stream"`. Derived MIME is advisory only: local preview MUST inspect actual file headers/magic bytes and enforce strict format/size/pixel caps; unsupported types MUST render metadata-only with no WebView HTML execution or external intent dispatch.

---

## 5. Minimum Common Domain Contract (Shared Target for D2 UI & D3 Rust Core)

Formal JSON Schemas live in `docs/drive/schemas/domain-types.v1.schema.json` and `docs/drive/schemas/domain-output.v1.schema.json`.

| Domain Type | Representation & Constraints | Visibility |
| --- | --- | --- |
| `DriveNodeId` | Opaque non-empty UTF-8 string (`1..=512` bytes), wire `drivewsid` (`<TYPE>::<zone>::<docwsid>`). | Public (UI & Rust) |
| `DriveFolderId` | Opaque non-empty UTF-8 string (`1..=512` bytes), root constant `"FOLDER::com.apple.CloudDocs::root"`. | Public (UI & Rust) |
| `DriveItemKind` | Closed enum: `"file"` \| `"fldr"` \| `"unsupported"`. | Public (UI & Rust) |
| `DriveItem` | `{ id: DriveNodeId, parent_id: DriveFolderId, kind: DriveItemKind, is_app_library: bool, display_name: String, size_bytes: Option<u64>, mime_type: Option<String>, mtime_iso8601: Option<String>, version: Option<String>, direct_children_count: Option<u32> }` | Public (UI & Rust) |
| `DriveCursor` | Opaque bounded token (`1..=1024` bytes, printable ASCII/URL-safe). See §6 for server-paging `UNKNOWN` note. | Public (UI & Rust) |
| `DriveServiceScope` | `{ service: "drive", region: "Global" \| "MainlandChina" }` | Public (UI & Rust) |
| `DrivePage` | `{ folder_id: DriveFolderId, items: Vec<DriveItem>, next_cursor: Option<DriveCursor>, folder_version: Option<String> }` | Public (UI & Rust) |
| `DownloadDescriptor` | `{ node_id: DriveNodeId, signed_url: ValidatedUrl(CookieFree), thumbnail_url: Option<ValidatedUrl(CookieFree)>, expected_size_bytes: Option<u64>, expected_version: Option<String> }` | **Internal-only** (never returned to UI or logged) |
| `DriveErrorCode` | Closed enum: `AUTH_EXPIRED`, `NOT_FOUND`, `RATE_LIMITED`, `TIMEOUT`, `NETWORK`, `PARSE`, `POLICY_VIOLATION`, `CANCELLED`, `CONFLICT`, `QUOTA_EXCEEDED`, `ADP_UNAVAILABLE`, `LIMIT_EXCEEDED`, `UNSUPPORTED_OPERATION`, `RANGE_NOT_SATISFIABLE`, `STALE_VALIDATOR`, `UNKNOWN`. | Public (UI & Rust; redacted English messages only) |

---

## 6. Explicit Unknowns, Limitations & Disabled Operations (`unknown_disabled`)

Per D1 rules, unverified protocol mechanics are **explicitly marked `UNKNOWN` and disabled (fail-closed)** rather than fabricated:

| Capability / Question | Status | Evidence / Reason | Required D2/D3 Behavior |
| --- | --- | --- | --- |
| **Server-side folder pagination cursor** for `retrieveItemDetailsInFolders` | **UNKNOWN** | Legacy Go (`go-core/drive.go:81-147@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`) sends a single POST with no cursor/limit parameters and receives all children in one response. No server cursor field is verified in static sources. | D3 MUST enforce finite decode/item caps (`max_response_bytes`, `max_items_per_page`). `DrivePage.next_cursor` supports bounded client-side slicing or future verified server cursors; repeated/looping or oversized cursors MUST fail closed (`LIMIT_EXCEEDED`/`PARSE`). |
| **Server-side search** | **UNKNOWN** | No Drive search endpoint exists in `go-core/` or `docs/REFERENCE.md`. | **Disabled.** D2 UI search operates strictly on already-loaded folder entries and clearly labels that boundary. |
| **Global delta / `changes/zone` / `changes/database`** | **CONFIRMED ABSENT** | `docs/REFERENCE.md:527-568@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` (`404 WSModuleNotFoundException`). | Do not attempt CloudKit `changes/*` on `docws` or `ckdatabasews` for `com.apple.CloudDocs`. Use `retrieveItemDetails` (`etag`) if polling is ever needed. |
| **Child content edit -> parent folder `etag` bump** | **UNKNOWN** | `docs/REFERENCE.md:625-642@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` verified unchanged stability only. | Do not assume unchanged folder `etag` guarantees unchanged child file bytes. |
| **Signed download URL lifetime (TTL)** | **UNKNOWN** | `docs/REFERENCE.md:520-523,820@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`. | Treat signed URLs as ephemeral single-use descriptors; never persist across app restarts or cache long-term. Re-mint via `retrieve_download_url` on expiry (`403`/`410`). |
| **CDN `If-Range` / `ETag` conditional resume & `416` body shape** | **UNKNOWN (partial)** | `Range: bytes=N-` returning `206` and refusing `200` on resume are verified (`go-core/drive_download.go:322-343@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`), but `If-Range`/`ETag` enforcement and exact `416` response body from `cvws` are not proven. | Resume ONLY when identity/validator/range semantics (`206`, valid `Content-Range` matching requested offset and total length, consistent `ETag` when present) are verified; otherwise discard partial staged file and restart cleanly from byte `0`. |
| **Advanced Data Protection (ADP) / PCS-locked Drive responses** | **UNKNOWN** | `docs/PRIVACY.md:28@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `docs/RUST_SUITE.md:47-48@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`. `pcsRequired` exists in `ValidateResponse` (`go-core/account.go:23@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`), but ADP-specific Drive error payloads are unobserved. | **Fail closed** with `ADP_UNAVAILABLE` (or `AUTH_EXPIRED`). Never attempt ADP/PCS bypass. |
| **iWork bundle export / `iworkexportws` / `iworkthumbnailws`** | **UNKNOWN / OUT OF SCOPE** | `docs/REFERENCE.md:690-700,824@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; `go-core/drive_download.go:177-184@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` returns `NOT_FOUND` when `data_token.url` is absent. | Disabled; surface as non-downloadable / metadata-only. |
| **Shared files (`cksharews`), Trash (`TRASH_ROOT`), and ALL write/mutation endpoints** | **OUT OF SCOPE / DISABLED** | Plan §1 (`photos-drive-plan.md`): Drive v1 is strictly read-only; no upload, mkdir, rename, move, delete, restore, shares, SAF/DocumentsProvider, or background sync. (`go-core/drive_ops.go`, `go-core/drive_upload.go` are intentionally excluded from D1/D3). | Absent from Rust Drive crate and UI; any attempt returns `UNSUPPORTED_OPERATION`. |

---

## 7. Proposed Bounded Resource Limits (Rust D3 Target)

These limits are **proposals** (`proposal`) for `icloud-drive` validated configuration, not legacy Go limits (Go uses unbounded `io.ReadAll` in `go-core/drive.go:108@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` and `go-core/drive_node.go:96@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, which Rust MUST NOT copy):

| Limit | Proposed Default | On Exceeded |
| --- | --- | --- |
| `max_metadata_response_bytes` (`list_folder`, `retrieve_item_details`, `retrieve_download_url`) | `8 MiB` (`8_388_608` bytes) | `LIMIT_EXCEEDED` (before JSON parse) |
| `max_items_per_page` | `500` items (configurable up to `2_000`) | `LIMIT_EXCEEDED` |
| `max_cursor_bytes` | `1_024` bytes | `LIMIT_EXCEEDED` / `PARSE` |
| `max_pages_per_walk` | `100` pages | `LIMIT_EXCEEDED` |
| `max_folder_depth` | `64` levels | `LIMIT_EXCEEDED` |
| `max_string_field_bytes` (`name`, `drivewsid`, `etag`, `zone`) | `1_024` bytes (`512` for IDs) | `LIMIT_EXCEEDED` / `PARSE` |
| `max_icon_bytes` | `1 MiB` (`1_048_576` bytes; Go used `16 MiB`) | `LIMIT_EXCEEDED` |
| `max_download_bytes` | Bounded by Kotlin private staging lease byte budget | `LIMIT_EXCEEDED` (abort & clean staged file) |
| `max_redirects` | `5` hops (`rust-core/crates/icloud-policy/src/lib.rs:8@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`) | `POLICY_VIOLATION(RedirectLimit)` |

---

## 8. Observed Protocol vs. Mock Expectations Matrix

Per D1 acceptance criteria, downstream implementers (D2/D3/D4) MUST distinguish facts grounded in observed/static code from synthetic mock expectations:

| Aspect | Observed / Static Code Evidence | Synthetic Mock Expectation (Must Be Verified Before Live) |
| --- | --- | --- |
| `drivews` & `docws` discovery in `/setup/ws/1/validate` | Confirmed in `go-core/account.go:61-63@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `go-core/drive_download.go:399-412@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `rust-core/crates/icloud-session/src/endpoints.rs:146-152@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`. | Exact behavior when `status` is `"disabled"` vs `"inactive"` vs omitted. |
| `retrieveItemDetailsInFolders` bare array request & response | Confirmed in `go-core/drive.go:84-144@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `docs/REFERENCE.md:469-499@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`. | Whether large folders ever return a server pagination token or partial batch (`partialData`). |
| `retrieveItemDetails` wrapped `{"items":[...]}` request & response | Confirmed in `go-core/drive_node.go:67-124@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `go-core/drive_node_test.go:15-42@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`. | Exact server error body on malformed IDs beyond `status: "ID_INVALID"`. |
| `download/by_id` zone path & bare `document_id` | Confirmed in `go-core/drive_download.go:130-143@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `go-core/drive_download_test.go:75-113@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`. | Signed URL expiry duration and exact HTTP status (`403` vs `410`) after expiry. |
| `cvws` CDN `CookieFree` requirement (no `Origin`/`Referer`/`Cookie`) | Confirmed in `go-core/drive_download.go:296-306@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `go-core/drive_download_test.go:189-229@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`, `docs/REFERENCE.md:800-803@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`. | Exact CDN response headers (`ETag`, `Content-Range` on `416`, `If-Range` support). |
| ADP / PCS-locked account error response | `pcsRequired` field in `go-core/account.go:23@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`; no live ADP payload captured. | Synthetic `ADP_UNAVAILABLE` fixtures are **proposals**; actual live HTTP status/JSON must be verified on a disposable test account before claiming ADP handling. |
| Error redaction & bounded limits | `icloud-types::ErrorCode` (`rust-core/crates/icloud-types/src/lib.rs:36-60@aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`). | Enforced locally in Rust/Kotlin; never relies on Apple error message text. |
