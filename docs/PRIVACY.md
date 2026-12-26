# Privacy hardening — stage 1
Based on upstream v0.3.4 (5f28820f41adb853dae2dace4506d23a97138bd2), GPL-3.0.

## Changes
- Photo locations: remote AutoNavi tile fetching and disk cache use removed. The map shows a local coordinate grid and existing photo markers; search/geocoding continues to use the bundled offline index. No satellite imagery is provided.
- Native large-file uploads: no default anisette provider; public domains and public IPs, URL credentials/queries/fragments, redirects and environment proxies are rejected by Go. HTTP is permitted only over loopback. HTTPS private LAN IPs use standard TLS validation. For the existing helper use an explicitly configured localhost/ADB tunnel; the global iCloud web upload path does not require this helper.
- Authentication: transient Apple ID/password/code Compose state, password and code cleared when submitted; Android FLAG_SECURE on main activity. This prevents ordinary screenshots and recent-app previews, not privileged device capture.
- Diagnostics: no persistent app behavior log; existing diagnostic cache and map tiles removed on app start. Diagnostic export contains app/OS versions only, not logcat, raw errors, model or fingerprint. Native Go logs suppressed. Release R8 strips direct Android Log calls; debug builds are not privacy releases.
- Updates: automatic checks default off and update URLs point to this fork. Existing explicit settings remain respected.
- System photo picker: no persistent device-config sync disabling or system-wide allowlist overrides. Activation only works when Android already permits the provider.
- Logout: a durable cleanup marker prevents session restoration/new login during failed or interrupted local deletion. Retry via error screen or restart; if unrecoverable, Android app-storage reset is required after backing up pending local files.
- Native build provenance: Gradle consumes newly generated AAR in its build directory, not the upstream checked-in binary. The upstream AAR and generated sources JAR are removed from the fork head; they remain in Git history, and are not trusted fork builds.

## Verify
```sh
python3 scripts/check_privacy.py
cd go-core
go vet ./...
go test -race -short -count=1 ./...
cd ..
./gradlew --max-workers=1 -Pkotlin.daemon.jvmargs=-Xmx4096m :app:testDebugUnitTest :app:assembleRelease
```
Android build requires JDK 25 (the Gradle daemon toolchain), Android SDK platform 37.0, Build Tools 36.0.0 and 37.0.0, NDK r30 (30.0.16248370), and Go 1.26+. Install the exact SDK package ID `platforms;android-37.0`, not `platforms;android-37`.
The build script installs gomobile and gobind at the version specified by go.mod.
Sign only a locally built release APK using a private signing key; do not distribute debug builds.

## Remaining risk / release gate
Go and source-level checks are not equivalent to Android runtime verification. Before using a real Apple Account, build and test Android login/2FA, global and regional uploads, downloads, map, session purge, device integrations and packet capture with a disposable test account. Room databases and media caches still rely on Android sandbox/device encryption rather than an independent encrypted database. No guarantee against rooted devices, OS/third-party library logs, or Apple service-side telemetry. Apple web/native APIs are unofficial and may change; Advanced Data Protection support is not established. Optional manual GitHub checks and AI model downloads still connect to their respective servers. Do not claim zero third-party traffic.
