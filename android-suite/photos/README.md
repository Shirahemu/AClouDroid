# AClouDroid `:photos` — Independent Photos App Shell

`android-suite/photos` is the standalone Android application module (`applicationId = "app.acloudroid.suite.photos"`) for AClouDroid Photos, built on the shared Material 3 `:design` library.

## Scope & Build-Variant Contract

- **Release (`src/release/`)**: Strictly disconnected shell (`DisconnectedReleasePhotosBackend`). Contains zero synthetic fixtures, forbids fake login, performs zero network calls, and clearly informs the user that the audited native Rust Photos backend is not yet connected.
- **Debug/Test (`src/debug/`)**: Binds `SyntheticDebugPhotosBackend` with local synthetic fixtures (`syn-photo-*`, `syn-video-*`, `syn-album-*`) and generated local PNG payloads in the private read-only sandbox cache so Gallery, Albums, Media Viewer, SAF export, consent, region, auth/2FA, logout, cancellation, and loading/empty/error/offline states can be verified without network access or real accounts.
- **No JNI / Live Service**: Native Rust bindings and live Apple endpoints are intentionally deferred to a subsequent PR.

## Privacy & Least-Privilege Guarantees

- **Zero Android permissions** declared in `AndroidManifest.xml` (no `READ_MEDIA_*`, `READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE`, or `INTERNET`).
- **Explicit SAF export only**: Media export uses `ActivityResultContracts.CreateDocument` to write from the local read-only sandbox cache (`cacheDir/photos-readonly-cache/`) to a user-chosen document URI.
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
