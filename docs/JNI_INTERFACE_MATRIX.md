# AClouDroid JNI/Kotlin Bridge — Unified Wire Matrix for Photos & Future Drive (Stage 2 P2 Draft)

Status: **DRAFT (not yet approved/agreed)** — prepared for cross-agent review & alignment (branch `agent/jni-bridge-01`, Stage 2 P2).
Scope: Rust `cdylib` (`rust-core/crates/icloud-jni`) <-> Typed Kotlin wrapper (`android-suite/jni-bridge`), unified wire contract covering **Photos** (current read-only facade) and **future Drive** (reserved wire surface), aligned with `android-suite/secure-storage` (`SessionStore`) and `android-suite/photos` (`PhotosBackendGateway`).

Cross-language golden JSON fixtures:
- `docs/protocol/jni/fixtures/rust_to_kotlin_envelopes.json`
- `docs/protocol/jni/fixtures/kotlin_to_rust_requests.json`

> [!IMPORTANT]
> **Explicit Limitations & Spec Gaps (No Unverified Claims)**
> 1. The agreed detailed spec at `https://github.com/Shirahemu/AClouDroid/pull/8#issuecomment-8134990149` was **not accessible** from this offline sandbox environment. Any naming, wire-format, or error-code differences from that comment must be reconciled during human/coordinator review.
> 2. Build/test commands (`cargo test`, `cargo clippy`, `./gradlew`) were **not executed** inside this sandbox because host Rust/JDK/Android toolchains are outside the permitted sandbox. Verification commands for the coordinator are listed in §10.
> 3. **Managed memory zeroization**: `ByteArray.fill(0)` on JVM/ART is **best-effort only** (ART compacting/copying GC, Binder/Keystore IPC, and JCA internals may retain prior copies). Rust `zeroize` scrubs owned buffers on drop but cannot erase copies outside Rust's address space.
> 4. **Live Apple compatibility**: Unverified; all tests use offline synthetic doubles/fixtures.
> 5. **No UniFFI**: Hand-written audited JNI 1.6 C-ABI table (`icloud-jni/src/jni_abi.rs`).
> 6. **Untouched boundaries**: `icloud-transport`, `icloud-session`, `android-suite/photos`, `android-suite/design`, and `android-suite/secure-storage` are **not modified** by this PR.

---

## 1. ABI Handshake & Hard Wire Bounds

| Constant | Value | Enforcement |
| --- | --- | --- |
| `JNI_ABI_MAJOR` | `1` | Must match exactly (`expectedMajor == 1`) |
| `JNI_ABI_MINOR` | `0` | Forward-compatible (`expectedMinor <= 0`) |
| `DTO_SCHEMA_VERSION` | `1` | Required in every JSON request/response (`schemaVersion == 1`) |
| `MAX_DTO_JSON_BYTES` | `1_048_576` (1 MiB) | Checked on both Kotlin and Rust sides before decode/return |
| `MAX_SECRET_BYTES` | `16_384` (16 KiB) | Cookie header & general secret `ByteArray` cap (matches `:secure-storage` `MAX_COOKIE_HEADER_BYTES = 16 KiB` and exceeds `icloud-transport` `MAX_HEADER_VALUE_LEN = 8 KiB`) |
| `MAX_APPLE_ID_BYTES` | `1_024` | Separate secret `ByteArray` cap for `beginSignIn` (does not shrink RFC/UTF-8 IDs) |
| `MAX_PASSWORD_BYTES` | `4_096` | Separate secret `ByteArray` cap for `beginSignIn` (bounded DoS cap that does not silently shrink `icloud-auth::SecretPassword` for long UTF-8 passphrases) |
| `MAX_VERIFICATION_CODE_BYTES` | `64` | Separate secret `ByteArray` cap for `verifySecondFactor` |
| `MAX_DSID_BYTES` | `64` | Separate secret `ByteArray` cap for `SessionStore` callback (strict 1..=64 ASCII `[A-Za-z0-9_-]`, no trim/normalization) |
| `MAX_CLIENT_ID_BYTES` | `64` | Session/JNI/Android Keystore `clientId`: strictly 1..=64 ASCII `[A-Za-z0-9_-]` with **zero** trimming, normalization, or transformation (per coordinator decision PR #8 comment `8145230447`; broader internal Photos Core remains unchanged) |
| `MAX_ARTIFACT_KEY_LEN` | `64` | Safe ASCII `[A-Za-z0-9_-]{1,64}` key for trusted-root `StagedFile` downloads |
| `DEFAULT_MAX_CONCURRENT_OPS` | `32` (configurable `1..=64`) | Per-bridge non-blocking semaphore (`QUEUE_FULL` when saturated) |
| `MAX_ACTIVE_BRIDGES` | `16` | Process-local bounded `BridgeRegistry` |
| `MAX_CANCELLATION_HANDLES_PER_BRIDGE` | `64` | Per-bridge `OperationTable` |
| `MAX_AUTH_ATTEMPTS_PER_BRIDGE` | `16` | Per-bridge `AuthAttemptTable` |
| `DEFAULT_STORE_QUEUE_CAPACITY` | `16` | Bounded `sync_channel` to dedicated blocking `StoreWorker` thread |

**Wire rules**:
- All JSON DTOs cross JNI strictly as UTF-8 `ByteArray` (`jbyteArray`), **never** `String` / `jstring` (avoids JNI Modified UTF-8 corruption and immutable string copies).
- All request DTOs use `#[serde(deny_unknown_fields)]` and require `schemaVersion = 1`.
- Secrets (`appleId`, `password`, 2FA `code`, `dsid`, `cookieHeader`) **never** appear in JSON DTOs, logs, `Debug`, or `toString()`.
- Raw signed CDN URLs, `ckdatabasews` URLs, cookies, HTTP headers, and Apple server bodies **never** cross JNI.

---

## 2. Exact Opaque Handle Models

| Handle | Fields | Ownership & Invalidation Rules |
| --- | --- | --- |
| `BridgeOwnerHandle` | `ownerId: Long` (`> 0`, monotonic `u64`, never reused) | Created by `createBridge`; invalidated immediately and idempotently by `close()`. Use after close returns `HANDLE_CLOSED`; `<= 0` or unknown owner returns `INVALID_HANDLE` / `HANDLE_CLOSED`. |
| `OperationHandle` | `ownerId: Long`, `opId: Long` (`> 0`, monotonic per client) | Registered before invoking any async JNI call; unregistered via RAII guard on return/unwind. `cancelOperation(ownerId, opId)` is idempotent. |
| `AuthAttemptHandle` | `ownerId: Long`, `attemptId: Long`, `sessionGeneration: Long` | `attemptId` is the **sole authoritative positive ID** issued by Kotlin Secure `coordinator.authorizeSignInAttempt()` (bound to owner & `READY` epoch), passed into `beginSignIn(storeAttemptId, ...)` and echoed back verbatim by `SignInOutcome.SecondFactorRequired`, `requestSmsCode`, `verifySecondFactor`, and `saveAtomicForAttempt`. Re-issuing supersedes the previous attempt; reusing any prior `storeAttemptId` fails closed (`CONFLICT`). Cross-owner -> `INVALID_HANDLE`; stale, superseded, cancelled, or generation mismatch -> `STALE_ATTEMPT` / `CANCELLED`. |
| `OpaqueMediaHandle` | `ownerId: Long`, `generation: Long`, `tokenId: Long`, `variant: MediaVariant` (`THUMBNAIL`, `MEDIUM`, `ORIGINAL`, `VIDEO_COMPLEMENT`) | Issued by library/changes/refresh/album/smart-album/recently-deleted queries. Mapped in Rust per-owner bounded `MediaHandleTable` to `icloud_photos_facade::MediaHandle`. Cleared immediately on generation change, `logout`, `retryCleanup`, or `close`. Cross-owner -> `INVALID_HANDLE`; generation mismatch -> `SESSION_INVALIDATED`; evicted/unknown -> `STALE_MEDIA_HANDLE`. |

---

## 3. Exact Kotlin <-> Rust JNI Entry Points (`JniNativeTransport`)

Package: `app.acloudroid.suite.jnibridge`
Class: `JniNativeTransport` (native library name: `"icloud_jni"`, JNI 1.6 `JNI_OnLoad`).
Every method returns strict UTF-8 JSON `ByteArray` containing `ResponseEnvelope<T>` (never throws Java exceptions; Rust panics return `INTERNAL_PANIC` envelope).

| Kotlin `external fun` Signature | Rust C-ABI Symbol | Secret `ByteArray` Args | Commit-Point? |
| --- | --- | --- | --- |
| `nativeHandshake(requestJson: ByteArray): ByteArray` | `Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeHandshake` | None | No |
| `nativeCreateBridge(requestJson: ByteArray, storeCallback: SessionStoreNativeCallback): ByteArray` | `..._nativeCreateBridge` | None | No |
| `nativeCloseBridge(ownerId: Long): ByteArray` | `..._nativeCloseBridge` | None | Idempotent teardown |
| `nativeCancelOperation(ownerId: Long, opId: Long): ByteArray` | `..._nativeCancelOperation` | None | Idempotent signal |
| `nativeGetStatus(ownerId: Long): ByteArray` | `..._nativeGetStatus` | None | No |
| `nativeCancelSignIn(ownerId: Long): ByteArray` | `..._nativeCancelSignIn` | None | No |
| `nativeRetryCleanup(ownerId: Long): ByteArray` | `..._nativeRetryCleanup` | None | Yes (cleanup commit) |
| `nativeBeginSignIn(ownerId: Long, opId: Long, requestJson: ByteArray, appleIdUtf8: ByteArray, passwordUtf8: ByteArray): ByteArray` | `..._nativeBeginSignIn` | `appleIdUtf8`, `passwordUtf8` | Yes if `Authenticated` |
| `nativeRequestSmsCode(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeRequestSmsCode` | None | No |
| `nativeVerifySecondFactor(ownerId: Long, opId: Long, requestJson: ByteArray, codeUtf8: ByteArray): ByteArray` | `..._nativeVerifySecondFactor` | `codeUtf8` | Yes if `Authenticated` |
| `nativeRefreshSession(ownerId: Long, opId: Long): ByteArray` | `..._nativeRefreshSession` | None | Yes on rotation |
| `nativeLogout(ownerId: Long, opId: Long): ByteArray` | `..._nativeLogout` | None | Yes (local revoke) |
| `nativeCheckPrimaryZone(ownerId: Long, opId: Long): ByteArray` | `..._nativeCheckPrimaryZone` | None | No |
| `nativeFetchLibraryPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeFetchLibraryPage` | None | No |
| `nativeFetchChanges(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeFetchChanges` | None | No |
| `nativeRefreshAssetUrls(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeRefreshAssetUrls` | None | No |
| `nativeFetchRecentlyDeletedPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeFetchRecentlyDeletedPage` | None | No |
| `nativeFetchRecentlyDeletedIds(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeFetchRecentlyDeletedIds` | None | No |
| `nativeFetchAlbums(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeFetchAlbums` | None | No |
| `nativeFetchAlbumAssets(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeFetchAlbumAssets` | None | No |
| `nativeFetchSmartAlbumPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeFetchSmartAlbumPage` | None | No |
| `nativeFetchCounts(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeFetchCounts` | None | No |
| `nativeDownloadMedia(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray` | `..._nativeDownloadMedia` | None (safe `artifactKey` only; trusted root constructs `StagedFile` paths) | Yes (atomic rename) |

### 3.1 Review #9 Integration Gate: Owner/Session-Bound `StagedFile` Staging Lease (BLOCKER — Draft for Secure Agent Alignment)

> [!CAUTION]
> **INTEGRATION BLOCKERS (NOT YET COMPLETE — Review #9 & #10):**
> 1. **Production `downloadMedia` is fail-closed (`POLICY_VIOLATION`)**: `stagedMediaRoot` has been **removed** from production `CreateBridgeRequestDto` / `JniBridgeConfig` so neither UI nor arbitrary JNI callers can pass raw filesystem paths or bypass the Review #9 staging lease.
> 2. **Unified owner/epoch/generation Staging Lease not yet wired**: requires cross-agent alignment with the Secure agent for bounded storage quotas (`maxEntries`, `maxTotalBytes`, `maxEntryBytes`), pre-stream reservation, fail-closed eviction, orphan `.tmp` / stale generation purge, and cache validation — strictly preserving the single tracked `AccountPhotosFacade::download_media` + Rust `PublishPermit` path with **zero** foreign callbacks under `PublishPermit`, **zero** inverted locks, **zero** raw paths in UI DTOs, and **FD/SAF explicitly excluded** from the Rust staging boundary.
> 3. **Host JNI & Android Instrumentation with packaged ARM64 `libicloud_jni.so`**: cross-compiling `aarch64-linux-android` `libicloud_jni.so`, packaging it into the `:photos` APK (coordinating with the Photos agent), verifying exported symbols / R8 keep rules / manifest / privacy / network isolation, and running live JVM JNI + `connectedDebugAndroidTest` remain **BLOCKED** pending NDK/Android toolchain execution by the coordinator and `:photos` wiring PR.

#### Target Contract for Alignment with Secure Agent

All media downloads MUST satisfy all five invariants simultaneously:
1. **Single tracked media path only**: Every download executes exclusively through `AccountPhotosFacade::download_media` (`RequestScope::CookieFree`, `IdentityOnly`, streaming `BoundedMediaDestination::StagedFile`, atomic rename strictly under Rust `SessionHandle::acquire_publish_permit`). No second untracked media path is permitted.
2. **Zero full-original buffering**: Originals and full media stream directly to the leased staging file; `BoundedMediaDestination::InMemory` is forbidden on the JNI boundary.
3. **Zero raw paths from UI or arbitrary JNI callers**: Neither UI nor arbitrary JNI callers pass filesystem paths (`tempPath`, `finalPath`, or arbitrary root strings). Only the trusted platform storage owner issues a bounded, owner/session-bound staging lease (`leaseId`, `ownerId`, `generation`, `epoch`).
4. **Bounded storage + fail-closed quotas**: Every lease reserves against explicit `(maxEntries, maxTotalBytes, maxEntryBytes)` budgets before streaming begins; quota or eviction failure aborts fail-closed without writing.
5. **No-follow, epoch/generation isolation & cache validation**: Every directory and file step verifies `NOFOLLOW_LINKS` / `symlink_metadata`, isolates artifacts by `(generation, epoch)`, validates container magic bytes before commit, and sweeps orphan `.tmp` files and stale generations on logout, `CleanupPending`, account switch, and cold start.

#### Proposed Lease Boundary (Draft — Requires Secure Agent Sign-Off)

```kotlin
// Invoked exclusively on the dedicated blocking worker (never UI thread, never reentrant)
interface MediaStagingLeaseCallback {
    // Reserves quota & creates a no-follow, generation/epoch-isolated staging lease.
    // Returns lease frame or error code (QUOTA_EXCEEDED / POLICY_VIOLATION / CLEANUP_PENDING).
    fun acquireStagingLease(
        ownerId: Long,
        generation: Long,
        opId: Long,
        artifactKeyUtf8: ByteArray,
        sizeClassCode: Int,
        maxBytes: Long,
    ): ByteArray

    // Finalizes accounting after Rust PublishPermit atomic rename succeeded.
    fun confirmLeaseCommitted(leaseId: Long, bytesWritten: Long, magicCode: Int): Int

    // Releases reservation & deletes staged temp artifact on error, cancel, or stale generation.
    fun abortStagingLease(leaseId: Long): Int

    // Purges stale generation directories & orphan temp files on logout/account switch/cold start.
    fun purgeStaleGenerations(activeGeneration: Long): Int
}
```

Open alignment items with the Secure agent before removing this blocker:
- Host-canonicalized private sandbox staging lease representation (FD and SAF URIs are explicitly **excluded** from the Rust `StagedFile` boundary; no foreign callbacks under Rust `PublishPermit`, no inverted locks).
- Exact quota defaults (`maxEntries`, `maxTotalBytes`, `maxThumbnailBytes`, `maxFullMediaBytes`) aligned with `PhotosSandboxCache` and `MediaDownloadLimits`.
- Ownership of `purgeStaleGenerations` during `CleanupPending` and `ColdStartCleanupGate`.

### 3.2 Future Drive Reserved Wire Surface (Stage 2 Alignment — Not Yet Implemented)

Future Drive (`icloud-drive` / `:drive`) MUST reuse this exact JNI 1.6 ABI (`JNI_ABI_MAJOR = 1`, `DTO_SCHEMA_VERSION = 1`), `ResponseEnvelope<T>`, `BridgeErrorDto`, attempt-bound `SessionStoreNativeCallback`, `OperationTable` pending-cancellation handshake, and the Review #9/#10 staging lease + Rust `PublishPermit` gate:
- **App & Service Isolation**: `:photos` and `:drive` are separate Android applications with distinct `applicationId`, separate `AndroidKeystoreSessionStore` scopes, separate `BridgeOwnerHandle` instances, zero `sharedUserId`, and zero cross-service Rust crate imports.
- **Reserved Opaque Handle**: `OpaqueDriveItemHandle(ownerId, generation, tokenId, transferKind)` stored in a bounded per-owner table (cleared on generation change, logout, or close; never exports raw `drivews` URLs, signed download/upload URLs, cookies, or headers).
- **Reserved Transfer Staging**: Drive downloads and uploads MUST stream exclusively via the unified owner/epoch/generation staging lease + Rust `PublishPermit` (never buffering full files in JNI `ByteArray`, no raw paths from UI, FD/SAF excluded from Rust).
- **Reserved Drive Error Vocabulary**: `DRIVE_ENDPOINT_UNAVAILABLE`, `QUOTA_EXCEEDED`, `CONFLICT`, `REGION_UPLOAD_LIMIT`, `NOT_FOUND`, `AUTH_EXPIRED`, `CANCELLED` mapped onto the shared `BridgeErrorDto`.

---

## 4. Exact Reverse JNI Callback Signatures (`SessionStoreNativeCallback` — Attempt-Bound ABI)

Invoked **exclusively** on Rust's dedicated single-threaded blocking worker (`"icloud-jni-store"`), never on Tokio async reactor threads and never on the Android UI thread.
Held by Rust via a single `GlobalRef` deleted deterministically on `close()` / `Drop`.

```kotlin
package app.acloudroid.suite.jnibridge

interface SessionStoreNativeCallback {
    // Attempt-bound initial sign-in commit (Stage 2 / Review #9 comment 8155215832 & Secure alignment).
    // JNI descriptor: (JIJ[B[B[B)I
    // `attemptId` MUST be the exact positive ID issued by Kotlin `coordinator.authorizeSignInAttempt()`
    // and passed into `beginSignIn(storeAttemptId, ...)`.
    // Requires attemptId > 0 and generation >= 1.
    // Returns: 0 = OK, 2 = WRITE_FAILED, 3 = COMMIT_UNCERTAIN, 4 = CLEANUP_FAILED
    fun saveAtomicForAttempt(
        attemptId: Long,
        regionCode: Int,
        generation: Long,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
    ): Int

    // Separate active-session cookie/token rotation refresh (NOT allowed in READY / SIGNED_OUT).
    // JNI descriptor: (JI[B[B[B)I
    // Requires expectedGeneration >= 1 matching the active stored generation.
    // Returns: 0 = OK, 2 = WRITE_FAILED, 3 = COMMIT_UNCERTAIN, 4 = CLEANUP_FAILED
    fun saveActiveRefresh(
        expectedGeneration: Long,
        regionCode: Int,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
    ): Int

    // LEGACY un-scoped initial save: ALWAYS fails closed (WRITE_FAILED = 2) in production
    // and wipes dsidUtf8/cookieHeaderUtf8/clientIdUtf8 in finally. ZERO production bypass.
    // JNI descriptor: (IJ[B[B[B)I
    fun saveAtomic(
        regionCode: Int,
        generation: Long,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
    ): Int

    // JNI descriptor: ()[B
    // First-APK no-restore policy (production default):
    //   [0x00]                       -> empty (exact length 1 -> Ok(None))
    //   null / [0x01...] / [0x02] / malformed / unknown tag -> fail closed with READ_FAILED
    // Future-restore binary codec (`0x01` record frame) is kept strictly outside production
    // (`allowRestoreRecordFrame = true` in non-production tests only):
    //   [0x01][region:1B][gen:8B BE][dsidLen:2B BE][dsid][cidLen:2B BE][cid][cookieLen:4B BE][cookie]
    fun load(): ByteArray

    // JNI descriptor: ()I  (0 = OK, 4 = CLEANUP_FAILED)
    fun markCleanupPending(): Int

    // JNI descriptor: ()I  (0 = OK, 4 = CLEANUP_FAILED)
    fun completeCleanup(): Int

    // JNI descriptor: ()I  (0 = FALSE, 1 = TRUE, 2 = READ_FAILED)
    fun isCleanupPending(): Int
}
```

### Callback Safety & Exception / Reentrancy Rules

1. **Exception Boundary**: Rust calls `ExceptionCheck` after every callback. Any Java/Kotlin `Throwable` is cleared with `ExceptionClear` (never propagated or logged) and mapped fail-closed:
   - `saveAtomicForAttempt` / `saveActiveRefresh` throwable or unknown status -> `SessionStoreError::CommitUncertain` (closes active session and transitions to `CLEANUP_PENDING`)
   - `load` / `isCleanupPending` throwable -> `SessionStoreError::ReadFailed`
   - `markCleanupPending` / `completeCleanup` throwable -> `SessionStoreError::CleanupFailed`
2. **Reentrancy Prohibition**:
   - Rust sets thread-local `IN_BRIDGE_CALLBACK = true` on `"icloud-jni-store"` around every callback; any reentrant `native*` call returns `REENTRANCY_DENIED` without acquiring locks.
   - Kotlin `SessionStoreCallbackAdapter` sets `ThreadLocal<Boolean> inStoreCallback = true` around every callback; any reentrant `JniBridgeClient` call (sync or `*Async`) returns `BridgeErrorCode.REENTRANCY_DENIED` before copying secrets or crossing JNI.
3. **Single-Authority Attempt Wiring with Secure (`SessionStorageCoordinator` + `AndroidKeystoreSessionStore`)**:
   - **Sole authority**: Kotlin `coordinator.authorizeSignInAttempt()` issues a positive `storeAttemptId: Long` bound to `(owner, READY epoch)`; re-issuing supersedes any prior attempt.
   - **End-to-end propagation**: The exact same `storeAttemptId` MUST flow from `coordinator.authorizeSignInAttempt()` -> `JniBridgeClient.beginSignInAsync/Blocking(storeAttemptId, ...)` -> `SignInOutcome.SecondFactorRequired.attempt.attemptId` -> `requestSmsCode` / `verifySecondFactor` -> `BridgeSessionStore.saveAtomicForAttempt(attemptId, record)`.
   - **Rejection invariants**:
     - Delayed attempt A, legacy unscoped `saveAtomic`, and `saveActiveRefresh` (when not active) MUST be rejected WITHOUT consuming a newly authorized attempt B.
     - Superseded 2FA for attempt A MUST fail closed (`STALE_ATTEMPT`) without disturbing attempt B.
     - `COMMIT_UNCERTAIN` from `saveAtomicForAttempt` closes any active session, sets `CLEANUP_PENDING`, and blocks sign-in/photos until `retryCleanup()` succeeds.
     - All 3 callback byte arrays (`dsidUtf8`, `cookieHeaderUtf8`, `clientIdUtf8`) are zeroized in `finally` on every path (success, invalid input, exception, reentry).
     - `clientId` is strictly 1..=64 ASCII `[A-Za-z0-9_-]` without trimming or normalization.
   - Must keep a single canonical `SessionStorageCoordinator` / `AndroidKeystoreSessionStore` instance per scope (never construct competing instances).

---

## 5. Exact State & Outcome Models (Kotlin `:jni-bridge`)

```kotlin
enum class BridgeRegion { GLOBAL, MAINLAND_CHINA }

enum class SessionStateKind {
    SIGNED_OUT, ACTIVE, EXPIRED, LOGGED_OUT, CLEANUP_PENDING
}

data class SessionSummary(
    val state: SessionStateKind,
    val region: BridgeRegion,
    val generation: Long,
    val hasAuthToken: Boolean,
    val hasHsaTrust: Boolean,
    val hasCloudKitPcs: Boolean,
    val hasCkDatabaseEndpoint: Boolean,
    val hasDriveEndpoint: Boolean,
    val hasDocsEndpoint: Boolean,
    val hasCalendarEndpoint: Boolean,
    val hasContactsEndpoint: Boolean,
    val hasPhotosUploadEndpoint: Boolean,
)

data class SessionStatus(
    val ownerId: Long,
    val summary: SessionSummary,
    val authInProgress: Boolean,
)

sealed interface SignInOutcome {
    data class SecondFactorRequired(
        val attempt: AuthAttemptHandle,
        val challenge: SecondFactorChallenge,
    ) : SignInOutcome

    data class Authenticated(val status: SessionStatus) : SignInOutcome

    data class RecoveryRequired(val reason: RecoveryReason) : SignInOutcome
}

sealed interface BridgeResult<out T> {
    data class Success<T>(val value: T) : BridgeResult<T>

    /**
     * Operation crossed its irreversible local commit-point (e.g., SessionHandle::establish
     * or atomic file rename) BEFORE or CONCURRENTLY with cancellation.
     * Callers MUST consume [value] (or explicitly call logout / generation cleanup) rather
     * than treating the operation as cancelled.
     */
    data class CommittedAfterCancel<T>(val value: T) : BridgeResult<T>

    data class Failure(val error: BridgeError) : BridgeResult<Nothing>
}
```

---

## 6. Exact Cancellation Semantics (Before vs. After Commit-Point)

| Operation | Commit-Point | Cancel Strictly BEFORE Commit-Point | Cancel AT/AFTER Commit-Point |
| --- | --- | --- | --- |
| `beginSignIn` (direct auth) | `SessionHandle::establish` under `session_transition_lock` | Aborts SRP/network; returns `Failure(CANCELLED)`; session remains `SIGNED_OUT`. | Returns `CommittedAfterCancel(SignInOutcome.Authenticated(status))`; Kotlin does **not** swallow as `CancellationException`. Caller must consume active session or call `logout()`. |
| `verifySecondFactor` | `SessionHandle::establish` under `session_transition_lock` | Aborts 2FA verify; returns `Failure(CANCELLED)`; session remains `SIGNED_OUT`. | Returns `CommittedAfterCancel(SignInOutcome.Authenticated(status))`. |
| `downloadMedia` | Atomic `fs::rename(temp_path, final_path)` under `PublishPermit` | Aborts stream, deletes `temp_path`; returns `Failure(CANCELLED)`. | File is atomically published; returns `CommittedAfterCancel(DownloadMediaResult)` with `generation` for platform generation-scoped cleanup. |
| `logout` | `SessionHandle::begin_logout_local` (`CleanupPending` + local wipe) | Local wipe is synchronous under lock; remote notify may cancel. | Returns `CommittedAfterCancel(Unit)` or `Failure(CLEANUP_PENDING)` if durable cleanup did not complete. |
| Read-only queries (`fetchLibraryPage`, `fetchChanges`, `fetchAlbums`, etc.) | None (idempotent reads) | Aborts request; returns `Failure(CANCELLED)`. | No irreversible side effect; if response already projected, returns `Success` or `Failure(CANCELLED)`. |

**Kotlin Coroutine Integration**:
- Every async call on `JniBridgeClient` runs on a dedicated bounded blocking worker pool (never the Android main/UI thread; main-thread synchronous calls are rejected fail-closed with `MAIN_THREAD_BLOCKED`).
- When a caller's coroutine is cancelled, `JniBridgeClient` invokes `nativeCancelOperation(ownerId, opId)` and awaits the native call's deterministic return under `NonCancellable` so that if Rust returned `ok = true, committed = true`, Kotlin delivers `BridgeResult.CommittedAfterCancel(value)` rather than throwing `CancellationException` and stranding a committed session!

---

## 7. Cross-Agent Error Mapping Matrix

| Rust `FacadeError` / `BridgeErrorCode` | Wire `code` | Wire `protocolCode` | `:photos` `PhotosErrorCode` (suggested mapping) |
| --- | --- | --- | --- |
| `BridgeErrorCode::AbiMismatch` | `ABI_MISMATCH` | `UNKNOWN` | `UNKNOWN` (fail-closed disconnected) |
| `BridgeErrorCode::HandleClosed` / `InvalidHandle` | `HANDLE_CLOSED` / `INVALID_HANDLE` | `UNKNOWN` | `UNKNOWN` |
| `BridgeErrorCode::StaleAttempt` | `STALE_ATTEMPT` | `UNKNOWN` | `AUTH_EXPIRED` / reset 2FA flow |
| `BridgeErrorCode::StaleMediaHandle` | `STALE_MEDIA_HANDLE` | `UNKNOWN` | Refresh media handles (`shouldRefreshMediaHandles = true`) |
| `BridgeErrorCode::QueueFull` | `QUEUE_FULL` | `UNKNOWN` | `RATE_LIMITED` / retryable (`isRetryable = true`) |
| `BridgeErrorCode::ReentrancyDenied` | `REENTRANCY_DENIED` | `CONFLICT` | `UNKNOWN` (programming invariant violation) |
| `BridgeErrorCode::PayloadTooLarge` / `InvalidUtf8` / `SchemaVersionMismatch` / `InvalidRequest` | `PAYLOAD_TOO_LARGE` / `INVALID_UTF8` / `SCHEMA_VERSION_MISMATCH` / `INVALID_REQUEST` | `UNKNOWN` | `PARSE` / `UNKNOWN` |
| `BridgeErrorCode::InternalPanic` | `INTERNAL_PANIC` | `UNKNOWN` | `UNKNOWN` |
| `FacadeError::Cancelled` | `CANCELLED` | `CANCELLED` | `CANCELLED` |
| `FacadeError::Auth(InvalidCredentials)` | `INVALID_CREDENTIALS` | `INVALID_CREDENTIALS` | `INVALID_CREDENTIALS` |
| `FacadeError::Auth(InvalidCode)` | `INVALID_CODE` | `INVALID_CODE` | `INVALID_CODE` |
| `FacadeError::Auth(WebAuthRequired(r))` | `WEB_AUTH_REQUIRED` + `recoveryReason` | `WEB_AUTH_REQUIRED` | `WEB_AUTH_REQUIRED` |
| `FacadeError::Auth(AccountLocked)` | `ACCOUNT_LOCKED` | `ACCOUNT_LOCKED` | `ACCOUNT_LOCKED` |
| `FacadeError::SessionExpired` / `SessionInvalidated` / `NotAuthenticated` / `RegionMismatch` | `AUTH_EXPIRED` / `SESSION_INVALIDATED` / `NOT_AUTHENTICATED` / `REGION_MISMATCH` | `AUTH_EXPIRED` | `AUTH_EXPIRED` |
| `FacadeError::CleanupPending` | `CLEANUP_PENDING` | `CONFLICT` | `CLEANUP_PENDING` (block sign-in until `retryCleanup`) |
| `FacadeError::Photos(SignedUrlExpired)` | `SIGNED_URL_EXPIRED` (`shouldRefreshMediaHandles = true`) | `UNKNOWN` | Refresh handles via `refreshAssetUrls` (do NOT rebuild session) |
| `FacadeError::Photos(RateLimited)` | `RATE_LIMITED` (`retryAfterSecs`, `isRetryable = true`) | `RATE_LIMITED` | `RATE_LIMITED` |
| `FacadeError::Photos(ZoneMissing)` / `PhotosEndpointUnavailable` | `ZONE_MISSING` / `PHOTOS_ENDPOINT_UNAVAILABLE` | `ZONE_MISSING` | `ZONE_MISSING` |
| `SessionStoreError::ReadFailed` | `STORAGE_READ_FAILED` | `UNKNOWN` | `UNKNOWN` |
| `SessionStoreError::WriteFailed` | `STORAGE_WRITE_FAILED` | `UNKNOWN` | `UNKNOWN` (prior active session preserved) |
| `SessionStoreError::CommitUncertain` | `STORAGE_COMMIT_UNCERTAIN` | `UNKNOWN` | `CLEANUP_PENDING` (fail-closed) |
| `SessionStoreError::CleanupFailed` | `STORAGE_CLEANUP_FAILED` | `UNKNOWN` | `CLEANUP_PENDING` (retryable) |

---

## 8. JSON Envelope Wire Format

Every JNI method returns strict UTF-8 JSON (`<= 1 MiB`):

```json
{
  "schemaVersion": 1,
  "ok": true,
  "committed": false,
  "cancelledAfterCommit": false,
  "data": { ... }
}
```

Error envelope:

```json
{
  "schemaVersion": 1,
  "ok": false,
  "committed": false,
  "cancelledAfterCommit": false,
  "error": {
    "code": "STALE_ATTEMPT",
    "protocolCode": "UNKNOWN",
    "message": "Authentication attempt is stale, cancelled, or no longer active.",
    "shouldRefreshMediaHandles": false,
    "shouldResetCursor": false,
    "isRetryable": false
  }
}
```

---

## 9. Guidance for Parallel Agents

1. **Secure-Storage / Keystore Integration Agent**:
   - Wire the single canonical `SessionStorageCoordinator` / `AndroidKeystoreSessionStore` to `BridgeSessionStore` (`saveAtomicForAttempt`, `saveActiveRefresh`, `load`, `markCleanupPending`, `completeCleanup`, `isCleanupPending`) via `SessionStoreCallbackAdapter` (in `:jni-bridge`).
   - Always call `coordinator.authorizeSignInAttempt()` BEFORE `JniBridgeClient.beginSignInAsync/Blocking(storeAttemptId, ...)` and pass that exact positive ID; revoke/supersede on `cancelSignIn()` or a newer sign-in attempt.
   - Do not allow legacy unscoped `saveAtomic` in `READY` (always fail closed) and never consume an authorized attempt B when rejecting delayed attempt A, legacy `saveAtomic`, or invalid `saveActiveRefresh`.
   - Ensure cold-start `ColdStartCleanupGate` runs BEFORE creating/signing into a `JniBridgeClient` (first-APK policy: no automatic `restore_session`).
   - Note: `HostJniSmokeTest` uses a synthetic in-memory store and does **not** prove live wiring with the real Secure coordinator.
2. **Photos UI Integration Agent**:
   - Plug `JniBridgeClient` behind `PhotosBackendGateway` in a future wiring PR (not this PR).
   - Obtain `storeAttemptId` from the Secure coordinator before calling `beginSignInAsync(storeAttemptId, ...)`.
   - Wrap user-entered Apple ID / password / 2FA code in `ZeroizableBytes` and close immediately after `beginSignIn` / `verifySecondFactor`.
   - Always handle `BridgeResult.CommittedAfterCancel` explicitly (consume the active session or invoke `logout()`, never drop silently).
   - Keep `downloadMedia` disabled / fail-closed until the Review #9/#10 owner/epoch/generation staging lease + Rust `PublishPermit` gate is signed off and wired; UI DTOs must never pass raw filesystem paths. On `SIGNED_URL_EXPIRED` or `STALE_MEDIA_HANDLE`, call `refreshAssetUrls` without rebuilding the session.

---

## 10. Verification Commands for Coordinator

From `rust-core/` (note: first run updates `Cargo.lock` with the new workspace member `icloud-jni`; no new external crates.io dependencies were added):

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

From repository root (requires JDK 25 and Android SDK `platforms;android-37.0`):

```sh
./gradlew -p android-suite --no-daemon :jni-bridge:testDebugUnitTest :jni-bridge:lintDebug :jni-bridge:assembleDebug :jni-bridge:assembleRelease

# End-to-end host JNI smoke test against real compiled host `cdylib` with `-Xcheck:jni`:
cargo build --manifest-path rust-core/Cargo.toml -p icloud-jni --offline
./gradlew -p android-suite --no-daemon :jni-bridge:testDebugUnitTest \
  -Pacloudroid.jni.hostLibDir="$(pwd)/rust-core/target/debug" \
  --tests "app.acloudroid.suite.jnibridge.HostJniSmokeTest"
```

## Stage 3 scoped extension — ABI 1.1 (incremental, fixture-only gate)

G1 owner agreement A1/A2/A3/A4/A5/A6, recorded against G0 44a0894f7535939c9a0caeffad155e506ea357c0. The existing signed-off v1 envelope, callback frame, entrypoint names and lifecycle request schema remain backward compatible. JNI ABI major stays 1; minor 1 advertises the new exports. Scoped creation/read request payload has **schemaVersion=2** (not a v1 fallback); responses deliberately retain the existing v1 typed result envelope so auth/cancel/commit semantics are not forked.

- Scoped create: `{"schemaVersion":2,"applicationId":"app.acloudroid.suite.photos","service":"PHOTOS","region":"GLOBAL","maxConcurrentOps":8,"maxMediaHandles":64}`. Exact package-to-enum mapping (also .live syntax); OS UID and A2 Android context own runtime isolation, not a caller string. Stage3 permits only base package + GLOBAL under `stage3-fixture` build. All default/live/release scoped creation fails POLICY_VIOLATION, including untested Mainland China. Existing v1 creation maintains prior Photos test behavior and must not be wired to live UI.
- `nativeScopedRead(Long ownerId, Long opId, ByteArray json)` accepts `{"schemaVersion":2,"generation":1,"operation":{"kind":"NOTES_SNAPSHOT"}}`. Scope immutable from creation. Positive signed Long owner/operation/generation; reject wrong service, inactive/stale/closed owner. No path, URL, secret, arbitrary HTTP method, user-supplied discovery. Legacy Photos exports reject all non-Photos scope.
- Read tags: PHOTOS_PRIMARY_ZONE, PHOTOS_LIBRARY_PAGE{cursor?}, PHOTOS_ALBUMS, PHOTOS_ALBUM_ASSETS{albumId,cursor?}, PHOTOS_COUNTS (disabled pending bounded batch evidence); DRIVE_LIST_FOLDER{folderId,localCursor?}, DRIVE_ITEM_DETAILS{itemId}; NOTES_SNAPSHOT; CALENDAR_COLLECTIONS, CALENDAR_LIST{day,zone}; CONTACTS_STARTUP; REMINDERS_SNAPSHOT. Photos library and album continuation markers are one-shot owner/generation/context-bound local handles; Drive local cursor remains disabled; no recently-deleted or writable service method in scoped ABI.
- `nativeBeginFixture`, `nativeVerifyFixture` use exact v1 BeginSignIn/VerifySecondFactor DTOs and actual attempt-bound accepted Rust auth flow. Fixed synthetic credentials only inside cfg fixture module/code. No credentials passed by caller. Reject non-fixture owner. Kotlin `createScoped`, `openFixtureSessionBlocking(storeAttemptId)`, `readScopedBlocking(generation,typedOperation,cancelToken)` return existing BridgeResult; read data is bounded JSON projection bytes. Neither auth route nor data fallback is available for a release bridge.
- A2 `ScopedSecureStorage` checks actual installed app ID, region, per-package namespace; `KeystoreBridgeStore` binds exact attempt/generation and verifies no-restore binary load. UI epoch suppresses stale completion, Rust generation and A2 authority remain authoritative. Owner quarantine retains authority until close drains. No callback under permit. No media publication; existing PolicyViolation gate remains. Photos and Drive metadata-only previews are truthful, actual file staging end-to-end remains outstanding.
- A3 `ServiceId` / `ReadOperation` map to static URI/method, exact discovered endpoint; `SessionHandle::execute_service_read` resolves from active binding, enforces credential metadata (dsid/clientId) from that snapshot, preserves marked URL and existing cancellation/expiry/atomic storage logic. Non-Photos facade dispatch feeds actual service-specific wire decoders; no one-off synthetic DTO fallback. All network responses from in-process fixture transport, no actual Apple request.
- Feature build `cargo build --locked --features stage3-fixture -p icloud-jni` ONLY for offlineDebug each app. Default library for offlineRelease/liveDebug/liveRelease; no fixture routes or bodies. Exact JNI class names kept by existing R8 rules. Verification: Rust `stage3_scoped` tests, host JVM `ScopedFixtureHostSmokeTest` with `-Pacloudroid.jni.requireFixtureTest=true` and actual library dir, per-app launcher+ART tests. Distinguish compiler, host, emulator and physical-device evidence. Unsupported operations intentionally disabled.
