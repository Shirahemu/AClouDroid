# AClouDroid Drive (`:drive`)

Standalone, privacy-first, read-only Android Drive application shell built on the shared Material You `:design` library.

## Package & Variants

- `applicationId`: `app.acloudroid.suite.drive` (`app.acloudroid.suite.drive.live` for `live` flavor)
- `minSdk`: 29, `targetSdk`: 37, `compileSdk`: 37
- Four build variants:
  - `offlineDebug`: Deterministic synthetic local fixtures only, zero network permissions.
  - `offlineRelease`: Strictly disconnected UI, zero synthetic fixtures, zero fake login, zero network permissions.
  - `liveDebug` / `liveRelease`: Fail-closed unwired shell with INTERNET only in the live overlay; sign-in and all network operations remain disabled.

## Read-Only & Security Boundaries

- **Read-only UI**: Folder traversal, breadcrumbs, bounded pagination, folders-first sorting, filtering of loaded items only (no unverified server search), item metadata, and bounded local preview for safe PNG/JPEG/WebP images and safe plain text.
- **No external exposure**: No Storage Access Framework (SAF) export, no `DocumentsProvider`, no `FileProvider`, no `ACTION_VIEW` / `ACTION_SEND` intents, no WebView or HTML rendering, no archive unpacking, no cloud write/mutation controls.
- **Least privilege**: Zero `uses-permission` entries in the common shell manifest; live overlay adds INTERNET only (merged/packaged manifests otherwise allow only the AndroidX self-signature `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` and `androidx.startup.InitializationProvider` with `EmojiCompatInitializer` + `ProcessLifecycleInitializer`; `profileinstaller`, `ui-tooling`, and `ui-test-manifest` are excluded so `MainActivity` is the sole activity), `allowBackup="false"`, explicit cloud-backup and device-transfer exclusions, `usesCleartextTraffic="false"`, no sharedUserId or cross-app state.
- **D2 synthetic cache boundary**: `DriveSandboxCache` permits writes (`allowSyntheticWrites = true`) ONLY in `offlineDebug` for deterministic synthetic fixtures; `offlineRelease`, `liveDebug`, and `liveRelease` construct it read-only (`allowSyntheticWrites = false`) so `putReadOnly` fails closed. `fd.sync()` failures fail closed without publishing. This D2 shell cache does NOT claim kernel-level `O_NOFOLLOW` TOCTOU immunity, cross-process lease authority, or on-disk media encryption; real/live downloads in D4 must use the audited P1 `:secure-storage` + P2 JNI trusted opaque lease staging boundary.
- **Transient credentials & fail-closed lifecycle**: Passwords and 2FA codes are never persisted in saved instance state; `FLAG_SECURE` protects credential entry and file preview; cold start never auto-restores a session; logout cancels active operations and verifies cleanup before allowing a new sign-in.

## Explicit Non-Claims

This module is a Stage 2 D2 offline UI shell. It does not connect to Apple or iCloud services and makes no claim of live iCloud Drive compatibility.
