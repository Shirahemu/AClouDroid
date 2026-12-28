# AClouDroid `:photos` — Independent Photos App Shell

`android-suite/photos` is the standalone Android application module (`applicationId = "app.acloudroid.suite.photos"`) for AClouDroid Photos, built on the shared Material 3 `:design` library.

## Scope & Build-Variant Contract

- **Release (`src/release/`)**: Strictly disconnected shell (`DisconnectedReleasePhotosBackend`). Contains zero synthetic fixtures, forbids fake login, performs zero network calls, and clearly informs the user that the audited native Rust Photos backend is not yet connected.
- **Debug/Test (`src/debug/`)**: Binds `SyntheticDebugPhotosBackend` with local synthetic fixtures (`syn-photo-*`, `syn-video-*`, `syn-album-*`) and generated local PNG payloads in the private read-only sandbox cache so Gallery, Albums, Media Viewer, SAF export, consent, region, auth/2FA, logout, cancellation, and loading/empty/error/offline states can be verified without network access or real accounts.
- **Cold-start policy (first test APK)**: Cold start **never** auto-restores an Apple session. Before a new explicit sign-in is permitted, cleanup of any previous ciphertext/key/cache must be confirmed across the storage boundary (`PhotosBackendGateway.inspectStartupStorageState` / `clearPreviousSessionArtifacts`) and `PhotosSandboxCache`. If storage state is uncertain or cleanup fails, the app enters fail-closed `CleanupPending` with explicit Retry and blocks sign-in and data access. Keystore is not implemented in this UI module.
- **No JNI / Live Service**: Native Rust bindings and live Apple endpoints are intentionally deferred to a subsequent PR.

## Privacy & Least-Privilege Guarantees

- **Zero Android permissions** declared in `AndroidManifest.xml` (no `READ_MEDIA_*`, `READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE`, or `INTERNET`).
- **Read-only sandbox cache & explicit SAF export**:
  - `PhotosSandboxCache` confines all writes to `cacheDir/photos-readonly-cache/`, enforces strict entry and total byte budgets (aborting if eviction fails), publishes via same-directory atomic replace (`ATOMIC_MOVE` + `REPLACE_EXISTING` without pre-deleting the target or falling back to non-atomic copy), bounds reads to `maxEntryBytes`, and removes both committed entries and orphan `.tmp_` staging files on `clearAll()`.
  - `PhotosSafExporter` exports already-cached local sandbox copies only via `ActivityResultContracts.CreateDocument` (no broad storage permissions and no live remote media streaming in this shell; future live wiring will introduce generation-isolated cache directories and streaming export).
  - **SAF partial-output / cancellation semantics**: `CreateDocument` creates the target document before writing starts; cancelling or failing mid-write attempts best-effort `DocumentsContract.deleteDocument` cleanup, but an empty or partial file may remain if the document provider does not support deletion.
- **No cleartext / no backup / no analytics / no third-party image fetchers**: `usesCleartextTraffic="false"`, `allowBackup="false"`, strict `photos_backup_rules.xml` & `photos_data_extraction_rules.xml`, zero `sharedUserId`, only `.MainActivity` exported.
- **Sensitive input protection**: `AccountScreen` sets `WindowManager.LayoutParams.FLAG_SECURE` while active and holds credential/2FA inputs strictly in transient in-memory `remember` state (never `rememberSaveable`).

## Verification Commands

Run from the repository root with JDK 25 and Android SDK `platforms;android-37.0`:

```sh
./gradlew -p android-suite --no-daemon :photos:lintDebug :photos:lintRelease
./gradlew -p android-suite --no-daemon :photos:testDebugUnitTest :photos:testReleaseUnitTest
./gradlew -p android-suite --no-daemon :photos:assembleDebug :photos:assembleRelease
./gradlew -p android-suite --no-daemon :photos:assembleDebugAndroidTest
```

If an emulator or device is attached, run instrumentation tests separately:

```sh
./gradlew -p android-suite --no-daemon :photos:connectedDebugAndroidTest
```
