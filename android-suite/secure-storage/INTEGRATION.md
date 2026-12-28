# Secure Storage & Generation-Scoped Media Cache Integration

Package: `app.acloudroid.suite.securestorage.integration` (in `android-suite/secure-storage`).

## Implemented Components

- `IntegrationContracts.kt`: Narrow, JNI-agnostic boundary interfaces and value types (`KeystoreSessionBridge`, `PrivateCacheNamespaceCleaner`, `EpochLivenessOracle`, `OwnerIncarnation`, `BoundedMediaSink`, `TrustedMediaStagingLease`, `MediaStagingLeaseRequest`, `MediaPresentationReader`, `TrustedMediaAssetKey`, `MediaQuotaConfig`, `PublishedMediaEntry`, `LifecycleGateState`, `IntegrationErrorCode`).
- `KeystoreSessionAdapter.kt`: Single-owner Android Keystore session adapter + `SingleOwnerScopeRegistry` / `CanonicalScopeAuthority` (non-reusable monotonic `OwnerIncarnation` + shared `scopeLock` across incarnations). Enforces byte-array secret handoff, immediate `SecretBytes` zeroization, `Throwable` -> `COMMIT_UNCERTAIN` / `CLEANUP_FAILED`, and strict **no-restore** (`loadNoRestore()`).
- `SessionStoreNativeCallbackAdapter.kt`: Adapter implementing the draft `SessionStoreNativeCallback` (`saveAtomic(regionCode: Int, generation: Long, dsid: ByteArray, cookieHeader: ByteArray, clientId: ByteArray): Int`, `load(): ByteArray`, `markCleanupPending(): Int`, `completeCleanup(): Int`, `isCleanupPending(): Int`):
  - **Active-session cookie refresh**: routes `saveAtomic` through `ColdStartSessionCoordinator.saveSessionFromNativeBoundary()` so initial sign-in (`READY_FOR_SIGN_IN`) commits a fresh session while active-session cookie refreshes (`ACTIVE_SESSION`) atomically update persisted cookies on the exact same authoritative `(ownerIncarnation, generation, region, dsid, clientId)` binding without changing UI epoch.
  - **Wire tags for `load(): ByteArray`**: `[0x00]` = `NONE`, `[0x01]` = `RECORD` (reserved, never emitted under first-APK no-restore policy), `[0x02]` = `READ_FAILED`. `NativeLoadFrameValidator.parseNoRestoreFrame()` fails closed on empty/trailing/unknown/`0x01` frames.
  - **Buffer ownership for `saveAtomic(...)`**: caller transfers transient `dsid`, `cookieHeader`, and `clientId` byte arrays; adapter uses them before wiping and unconditionally zeroizes all three in `finally` on **every** exit path (early reject, reentry, `WRITE_FAILED`, `COMMIT_UNCERTAIN`, `Throwable`, `OK`).
- `ColdStartSessionCoordinator.kt`: Single-owner, POSIX `FileLock`-serialized lifecycle coordinator:
  - Strict lock order: `lifecycleLock -> authority.scopeLock -> cacheLock`.
  - Starts closed (`CLOSED_COLD_START`), opens `READY_FOR_SIGN_IN` only after confirmed deletion of session ciphertext, Keystore key, and **all** registered `PrivateCacheNamespaceCleaner`s.
  - Separate atomic `updateActiveSession(...)` verifies full `ActiveSessionBinding` (same `ownerIncarnation`, `generation`, `region`, `dsid` SHA-256 constant-time match, `clientId`); proven `WRITE_FAILED` preserves prior cookies & active session; `COMMIT_UNCERTAIN` immediately invalidates active session and enters `CLEANUP_PENDING`.
  - `close()` revokes `ScopeAuthorityLease` and drains/cancels all attached caches (`revokeAuthorityAndDrain()`) **before** releasing the scope slot, so a closed owner can never read, write, abort, or unscoped-delete a new owner's files even if the new owner reuses the same generation number and asset key.
- `MediaContentValidator.kt`: Bounded magic-byte (`JPEG`, `PNG`, `GIF`, `WEBP`, `ISO_BMFF`), HTML/XML error-page rejection, `PREVIEW_IMAGE` vs `ANY_SUPPORTED_MEDIA` policy, and declared MIME consistency checks.
- `GenerationScopedMediaCache.kt`: Private `noBackupFilesDir` per-generation (`gen_<generation>`) media cache:
  - Unifies `BoundedMediaSink` (chunked streaming) AND `TrustedMediaStagingLease` (for Rust `BoundedMediaDestination::StagedFile` with Rust `PublishPermit` handoff, zero raw paths from UI/JNI, 64-byte header validation without buffering originals).
  - Per-sink/lease `ReservationKey(ownerIncarnation, epoch, generation, sinkId)` registry: idempotent release of only registered own reservations; closes open staging descriptors on logout/drain; accounts for staged + committed bytes in total budget.
  - `readVerifiedChunks`: validates owner authority, incarnation, epoch, `NOFOLLOW_LINKS`, disk size, and leading magic signature **before** delivering any bytes to `consumer`, and releases `cacheLock` + `scopeLock` **before** invoking `consumer` (zero `cacheLock -> lifecycleLock` inversion).
  - Cleanup (`deleteAllNamespacesDurable`) requires active owner authority under `scopeLock -> cacheLock`.

## Single-Process Boundary & Cross-Process Notes

- AClouDroid suite apps operate as **single-owner, single-process** apps (no `android:process` services sharing session or media cache state).
- Within the process, `SingleOwnerScopeRegistry` + `CanonicalScopeAuthority.scopeLock` + non-reusable `OwnerIncarnation` serialize ownership transfer, drain active sinks/readers before release, and block any stale owner from touching a new owner's files.
- Across same-UID secondary processes (defense-in-depth), `ColdStartSessionCoordinator` and `AndroidKeystoreSessionStore` serialize mutations using parent-anchored POSIX `FileLock` files in `noBackupFilesDir`. OS `FileLock` unavailability fails closed without un-locked destructive fallbacks.

## Cross-Language JNI Contract Fixtures

- [jni_contract_fixtures_v1.json](src/test/resources/jni_contract_fixtures_v1.json) + `JniContractFixturesTest` provide shared test vectors for:
  - `load()` wire frames (`0x00`, `0x01` reserved/no-restore, `0x02` `READ_FAILED`, empty/trailing/unknown).
  - `clientId` unified policy (`1–64` ASCII `[A-Za-z0-9_-]`, no truncation, trimming, case-folding, or normalization; Photos Core unchanged).
  - `saveAtomic` input zeroization across all exit paths.
