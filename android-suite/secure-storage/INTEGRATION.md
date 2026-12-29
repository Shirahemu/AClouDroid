# Secure Storage & Generation-Scoped Media Cache Integration

Package: `app.acloudroid.suite.securestorage.integration` (in `android-suite/secure-storage`).

## Implemented Components

- `IntegrationContracts.kt`: Narrow, JNI-agnostic boundary interfaces and value types (`KeystoreSessionBridge`, `PrivateCacheNamespaceCleaner`, `EpochLivenessOracle`, `OwnerIncarnation`, `BoundedMediaSink`, `TrustedMediaStagingLease`, `MediaStagingLeaseRequest`, `MediaPresentationReader`, `TrustedMediaAssetKey`, `MediaQuotaConfig`, `PublishedMediaEntry`, `LifecycleGateState`, `IntegrationErrorCode`).
- `KeystoreSessionAdapter.kt`: Single-owner Android Keystore session adapter + `SingleOwnerScopeRegistry` / `CanonicalScopeAuthority` (non-reusable monotonic `OwnerIncarnation` + shared `scopeLock` across incarnations). Enforces byte-array secret handoff, immediate `SecretBytes` zeroization, `Throwable` -> `COMMIT_UNCERTAIN` / `CLEANUP_FAILED`, and strict **no-restore** (`loadNoRestore()`).
- `SessionStoreNativeCallbackAdapter.kt`: Adapter implementing the agreed JNI/Photos ABI `SessionStoreNativeCallback`:
  - **Mandatory attempt-bound initial sign-in in `READY_FOR_SIGN_IN` (zero production bypasses)**:
    - Initial sign-in publication in `READY_FOR_SIGN_IN` is permitted **exclusively** via `saveAtomicForAttempt(attemptId: Long, regionCode: Int, generation: Long, dsid: ByteArray, cookieHeader: ByteArray, clientId: ByteArray): Int` (and `ColdStartSessionCoordinator.commitSignIn(attemptId: SignInAttemptId, ...)`), requiring an exact match with the currently armed `SignInAttemptId` issued by `authorizeSignInAttempt()`.
    - `SignInAttemptId` is allocated from a **process-wide monotonic, overflow-safe** counter in `SingleOwnerScopeRegistry` (`1..Long.MAX_VALUE`, failing closed with `OWNER_CONFLICT` at `Long.MAX_VALUE` without wrap-around or ID reuse across `close()`/`reopen()` incarnations), AND `KeystoreNativeCallbackAdapter` binds strictly to its `OwnerIncarnation` — blocking replay both via an old adapter AND via a misrouted new adapter.
    - Legacy 5-arg `saveAtomic(...)` **always fails closed (`WRITE_FAILED`) in `READY_FOR_SIGN_IN`** (so a cancelled-before-commit attempt A can never hijack a newly authorized attempt B).
    - Active-session cookie refresh (`saveAtomicActiveRefresh(...)` and legacy `saveAtomic(...)`) is strictly limited to `ACTIVE_SESSION` on the exact authoritative `(ownerIncarnation, generation, region, dsid, clientId)` binding without changing UI epoch.
  - **Atomic lock-bound `NativeSaveOutcome`**: `ColdStartSessionCoordinator` decides `COMMITTED` (`OK`), `PROVEN_NO_COMMIT_UNCHANGED` (`WRITE_FAILED`), or `QUARANTINED_UNCERTAIN` (`COMMIT_UNCERTAIN`) strictly under `lifecycleLock` with zero post-lock racy snapshot checks. Pending coordinator/store markers or marker probe failures that invalidate an active session ALWAYS return `COMMIT_UNCERTAIN` (never `WRITE_FAILED`).
  - **Wire tags for `load(): ByteArray`**: `[0x00]` = `NONE`, `[0x01]` = `RECORD` (reserved, never emitted under first-APK no-restore policy), `[0x02]` = `READ_FAILED`. `NativeLoadFrameValidator.parseNoRestoreFrame()` fails closed on empty/trailing/unknown/`0x01` frames.
  - **Buffer ownership for `saveAtomic(...)`**: caller transfers transient `dsid`, `cookieHeader`, and `clientId` byte arrays; adapter uses them before wiping and unconditionally zeroizes all three in `finally` on **every** exit path (early reject, reentry, `WRITE_FAILED`, `COMMIT_UNCERTAIN`, `Throwable`, `OK`).
- `ColdStartSessionCoordinator.kt`: Single-owner, POSIX `FileLock`-serialized lifecycle coordinator:
  - Strict lock order: `lifecycleLock -> authority.scopeLock -> cacheLock`.
  - Strict separation of `invalidateInMemoryToCleanupPendingLocked()` (safe outside OS process lock) vs `enterUncertainCommitQuarantineUnderProcessLockLocked()` (runs ONLY inside `fileOps.withProcessLock(lockFile)` — zero un-locked destructive fallback).
  - Non-blocking `close()` invalidation under `lifecycleLock`, followed by drain of active readers and native writers OUTSIDE `lifecycleLock`; scope ownership slot is released ONLY once all caches have fully drained (deferred release hook gates handoff if any reader/writer is still running).
- `MediaContentValidator.kt`: Bounded magic-byte (`JPEG`, `PNG`, `GIF`, `WEBP`, `ISO_BMFF`), HTML/XML error-page rejection, `PREVIEW_IMAGE` vs `ANY_SUPPORTED_MEDIA` policy, and declared MIME consistency checks.
- `GenerationScopedMediaCache.kt`: Private `noBackupFilesDir` per-generation (`gen_<generation>`) media cache:
  - Unifies `BoundedMediaSink` (chunked streaming) AND the lock-free 3-phase `TrustedMediaStagingLease` for Rust `BoundedMediaDestination::StagedFile` (aligned with JNI #10):
    1. `acquireStagingLease`: accounts for **all** physical files (including existing same-key target until atomic rename, committed, active reserved, per-generation staging, and fail-closed untracked/orphan/failed-delete enumeration), safely evicts oldest *other* same-generation committed entries BEFORE writes, and enforces `maxConcurrentActiveSinks` (FD / zero-byte lease cap). Raw paths remain strictly `internal` via `trustedPathsFor(lease)`.
    2. `prepareForRustPublish()`: verifies unique lease-bound `finalPath` is `ABSENT`, validates `NOFOLLOW_LINKS`, `actualSize <= reservedBytes`, 64-byte header magic/type, and computes streaming SHA-256 identity (8 KiB chunks, zero full-file buffering) under lock, then **releases all Kotlin locks** before Rust executes atomic rename under Rust's own `PublishPermit`.
    3. `confirmRustPublished(token)`: verifies lease ID (rejects cross-lease/double-confirm), verifies `tempPath` is `ABSENT` (rejects no-rename), fsyncs generation directory, and stream-verifies `finalPath` size, magic, and SHA-256 identity; on failure deletes/quarantines ONLY this lease's unique files without disturbing prior or concurrent successful publications.
    4. `logout()` / `retryCleanup()` call `cancelAndAwaitNativeWritersDrained()` and remain in `CLEANUP_PENDING` until all in-flight native writers have exited before declaring `READY_FOR_SIGN_IN`.
  - `readVerifiedChunks`: validates owner authority, incarnation, epoch, `NOFOLLOW_LINKS`, disk size, and leading magic signature **before** delivering any bytes to `consumer`, releases `cacheLock` + `scopeLock` **before** invoking `consumer`, and performs a final presentation check **after** the last consumer callback.

## Single-Process Boundary & Cross-Process Notes

- AClouDroid suite apps operate as **single-owner, single-process** apps (no `android:process` services sharing session or media cache state).
- Within the process, `SingleOwnerScopeRegistry` + `CanonicalScopeAuthority.scopeLock` + non-reusable `OwnerIncarnation` serialize ownership transfer, drain active sinks/readers before release, and block any stale owner from touching a new owner's files.
- Across same-UID secondary processes (defense-in-depth), `ColdStartSessionCoordinator` and `AndroidKeystoreSessionStore` serialize mutations using parent-anchored POSIX `FileLock` files in `noBackupFilesDir`. OS `FileLock` unavailability fails closed without un-locked destructive fallbacks.

## Cross-Language JNI Contract Fixtures

- [jni_contract_fixtures_v1.json](src/test/resources/jni_contract_fixtures_v1.json) + `JniContractFixturesTest` provide shared test vectors for:
  - `load()` wire frames (`0x00`, `0x01` reserved/no-restore, `0x02` `READ_FAILED`, empty/trailing/unknown).
  - `clientId` unified policy (`1–64` ASCII `[A-Za-z0-9_-]`, no truncation, trimming, case-folding, or normalization; Photos Core unchanged).
  - `saveAtomic` input zeroization across all exit paths.

## Stage 3 scoped storage (A2)

`ScopedSecureStorage.create(context, SecureService, SessionRegion)` checks the exact
installed package against the immutable service (base or .live). The same per-service
scope is used across region choices so a change cannot bypass cleaning stale local state.
The OS application UID still isolates all installed packages. New owners do not restore
previous records. The region-bound callback only accepts explicit attempt-bound initial
save and explicit generation-bound refresh, rejecting the legacy callback and wiping
owned byte arrays on all outcomes.

The staging proof is now the **exact issued object**, not a local scalar lease ID.
The SHA-256 proof is privately copied. Another cache instance cannot access the lease's
trusted paths or redeem a coincidentally matching numeric ID. Preparation and confirmation
are single-use; writer drain callbacks run after scope/cache/lease locks are released.
Cancellation after rename removes only that unconfirmed lease's unique target. The existing
whole-path cleanup gate remains mandatory; media is not encrypted at rest.

Neither this change nor the fixture UI enables download publication. Native trusted lease
registry, per-operation bound permit and race-safe filesystem identity (including hardlink
and TOCTOU proof) have not yet been accepted. Existing native Photos/Drive download remains
fail-closed. Do not expose or reconstruct internal staging paths in Kotlin feature/UI code.
