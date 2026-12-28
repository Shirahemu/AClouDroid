# AClouDroid `:photos` — Independent Photos App Shell

`android-suite/photos` is the standalone Android application module (`applicationId = "app.acloudroid.suite.photos"`) for AClouDroid Photos, built on the shared Material You (`:design`) library.

## First-APK Scope & Build-Flavor Contract

The first APK is **strictly read-only**: no cold-start session auto-restore, no cloud mutations (upload/modify/trash/recover/expunge), no SAF/export, and no telemetry/analytics.

Two `transport` product flavors isolate network permissions:

- **`offline` (default, zero `INTERNET` permission)**:
  - `offlineDebug` (`src/offlineDebug/`): binds `SyntheticDebugPhotosBackend` with local synthetic fixtures (`syn-photo-*`, `syn-video-*`, `syn-album-*`), opaque `PhotosAuthAttemptHandle` tracking, monotonic session generations, and generated local PNG payloads in the read-only sandbox cache. Zero network calls.
  - `offlineRelease` (`src/offlineRelease/`): binds `PhotosIntegrationBridgeAdapter` with `UnwiredPhotosNativeBridgePort` & `UnwiredPhotosSessionCleanupPort`. Contains zero synthetic fixtures, forbids fake login, declares zero Android permissions, and stays disconnected until the integration gate passes.
- **`live` (`applicationIdSuffix = ".live"`, `src/live/AndroidManifest.xml` declares `INTERNET` only)**:
  - Reserved for direct Apple transport once the JNI bridge and Secure Storage contracts pass the integration gate.
  - Binds `PhotosIntegrationBridgeAdapter` with fail-closed unwired ports (`UnwiredPhotosNativeBridgePort` / `UnwiredPhotosSessionCleanupPort`) until both bridges are integrated. Performs **zero live Apple requests**, contains zero synthetic fixtures, and never claims real JNI/Keystore readiness.

## Narrow Integration Interfaces & State Machine Guarantees

- **Narrow boundary ports (`PhotosIntegrationPorts.kt`)**:
  - `PhotosNativeBridgePort`: aligned with the draft `JniBridgeClient` contract using `PhotosBridgeResult` (`Success` / `CommittedAfterCancel` / `Failure`), `PhotosBridgeSessionStateKind` (`SignedOut` / `Active` / `Expired` / `LoggedOut` / `CleanupPending`), opaque `PhotosAuthAttemptHandle` (`owner + attempt + generation`), opaque `PhotosMediaHandle` (`owner + generation + token + variant`), strict `PhotosBridgeClientIdPolicy` (`1..64` ASCII `[A-Za-z0-9_-]`, zero truncation/normalization), and `PhotosJniLoadFramePolicy` (`READ_FAILED = 0x02`, unknown/corrupted frames fail closed). Never accepts filesystem or `StagedFile` paths (`File`/`Path`/`Uri`/`tempPath`/`finalPath`) from UI; generation-isolated `StagedFile` paths belong strictly to the trusted native/storage layer.
  - `PhotosSessionCleanupPort`: aligns cold-start/logout cleanup with `PhotosBridgeSessionStateKind` and `ColdStartCleanupGate` without modifying `:secure-storage`.
  - `PhotosIntegrationBridgeAdapter`: remains fail-closed unless both ports report `isWired == true`.
- **Off-UI blocking execution**: `PhotosAppController` runs all cold-start storage inspection, cache cleanup, logout teardown, and backend calls on `ioDispatcher` (`Dispatchers.IO` in production), starting in fail-closed `PhotosSessionState.Initializing`.
- **State & cancellation semantics**:
  - `CleanupPending` blocks sign-in and library access on `StartupStorageUncertain`, `StartupCleanupFailed`, `LogoutCleanupFailed`, and `CommitUncertain` until `retryLogoutCleanup()` confirms both storage artifacts and sandbox cache are clean.
  - Commit-point cancellation: both explicit `PhotosBridgeResult.CommittedAfterCancel` and late `Authenticated(ownerId, generation)` after UI cancellation trigger explicit owner+generation-scoped `signOut(ownerId, generation)` + cleanup rather than silently dropping a committed session.
- **Privacy & least-privilege**:
  - `offline` declares zero Android permissions; `live` declares only `INTERNET`.
  - `usesCleartextTraffic="false"`, `allowBackup="false"`, strict `photos_backup_rules.xml` & `photos_data_extraction_rules.xml`, zero `sharedUserId`, only `.MainActivity` exported, zero logging/telemetry.
  - `AccountScreen` sets `FLAG_SECURE` while active and holds credentials/2FA codes only in transient `remember` state (never `rememberSaveable`).
  - Reproducible 64-bit ABI packaging (`arm64-v8a`, `x86_64`) with `useLegacyPackaging = false` for 16 KB page alignment.

## Reproducible Build & Audit Commands

Run from the repository root with pinned JDK 25 and Android SDK (`platforms;android-37.0`, `build-tools;36.0.0`, `build-tools;37.0.0`):

```sh
# Source, toolchain, dependency, privacy, secret, and manifest audit (runs offline)
python3 -m unittest discover -s scripts -p 'test_audit_photos_release.py' -v
python3 scripts/audit_photos_release.py --repo-root .

# Full reproducible build, lint, unit tests, APK/ELF/signature audit, and instrumentation smoke
bash scripts/build_photos_pipeline.sh
```

To generate or enforce Gradle dependency lockfiles:

```sh
./gradlew -p android-suite -PenableDependencyLocking=true dependencies --write-locks
ENABLE_DEPENDENCY_LOCKING=true bash scripts/build_photos_pipeline.sh
```
