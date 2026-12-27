# `icloud-session`

Typed, concurrency-safe iCloud account/session state machine for the AClouDroid Rust suite.
Licensed under `GPL-3.0-only`.

## Scope and Invariants

- **Owned handle (no global pointer):** Callers own `SessionHandle<C, S>` values; multiple isolated sessions and accounts can coexist in the same process without shared mutable state.
- **Explicit region selection:** Each session handle is bound to `Region::Global` (`https://setup.icloud.com`) or `Region::MainlandChina` (`https://setup.icloud.com.cn`). Silent cross-region fallback is deliberately omitted; cross-region seeds, endpoints, or `421` responses fail closed.
- **Policy-validated endpoint discovery:** `/setup/ws/1/validate` and `/setup/ws/1/accountLogin` JSON payloads are bounded and parsed into `ValidatedSetupPayload`. Every discovered service URL (`ckdatabasews`, `drivews`, `docws`, `calendar`, `contacts`, `photosupload`) has trailing `/` and redundant `:443` stripped and is validated through `icloud_policy::validate(..., RequestScope::Session(region))`.
- **Deterministic cookies & rotation:** `CookieSet` stores cookies in sorted `BTreeMap` order with quote stripping, RFC 2965 `$`-attribute skipping, case-insensitive deduplication, and `Max-Age=0` deletion. Routine cookie rotation persists atomically without bumping `generation` (preserving `docs/AGENTS.md` §5.3).
- **Single-flight refresh & anti-resurrection:** Concurrent `refresh()` callers coalesce onto one `/setup/ws/1/validate` request. A monotonic invalidation `epoch` is checked before committing so logout or account switch during an in-flight refresh discards the stale response and never resurrects the old session.
- **Scope separation:** `build_cookie_free_request()` uses `RequestScope::CookieFree` and never attaches session cookies or account headers, even while a session is active.
- **UI-safe summary & redaction:** `SessionSummary` contains only non-secret readiness flags, `state`, `region`, and `generation`. `Debug` and `Display` redact cookies, DSIDs, tokens, and raw Apple payloads. Owned secret buffers are zeroized on drop via `zeroize`, with the caveat that copies created inside third-party HTTP/TLS/allocator buffers cannot be erased by this crate.
- **Storage boundary:** `SessionStore` defines atomic-write and durable-cleanup-marker (`CleanupPending`) semantics matching `docs/PRIVACY.md`. `InMemorySessionStore` is for synthetic tests only and does **not** persist across process restarts; Android Keystore-backed encrypted persistence is a later platform integration task. Plaintext persistence is forbidden.

## Observed Legacy Source Behavior vs Unverified Server Assumptions

- **Verified from `go-core/session.go`, `go-core/account.go`, and `docs/AGENTS.md`:**
  - Required core web cookies: `X-APPLE-WEBAUTH-TOKEN`, `X-APPLE-WEBAUTH-HSA-TRUST`, `X-APPLE-WEBAUTH-PCS-CloudKit`.
  - `/setup/ws/1/validate` and `/setup/ws/1/accountLogin` return `dsInfo.dsid`, `webservices.{ckdatabasews,drivews,docws,calendar,contacts,photosupload}.url`, and optional `trustTokens`.
  - `/setup/ws/1/logout?trustBrowsers=false&allBrowsers=false` revokes the current browser web session without signing out other devices.
- **Deliberately not carried over from Go:**
  - Process-global `currentSession` pointer.
  - Silent `Global <-> MainlandChina` region switching on `421`.
  - Production test-host exceptions in redirect/cookie attachment.
  - Storing raw `AccountInfoJSON` in UI-accessible state.
- **Unverified against live Apple servers:**
  - Live `/validate`, `/logout`, cookie rotation, and Advanced Data Protection behavior have not been verified against real Apple accounts; all tests use synthetic fixtures and an injected scripted transport.

## Android `aarch64-linux-android` Cross-Build Verification Commands

Verified target environment: Rust `1.101.0`, Android NDK r30 (`30.0.16248370`), Android API 29 (`aarch64-linux-android29-clang` and `llvm-ar`). Run from `rust-core/` with `ANDROID_NDK_HOME` pointing to NDK r30:

```sh
# Adjust host tag for your build host: darwin-x86_64 (macOS) or linux-x86_64 (Linux)
HOST_TAG="darwin-x86_64"
TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG/bin"

export CC_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android29-clang"
export CXX_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android29-clang++"
export AR_aarch64_linux_android="$TOOLCHAIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/aarch64-linux-android29-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$TOOLCHAIN/llvm-ar"

rustup target add aarch64-linux-android
cargo build --workspace --target aarch64-linux-android --locked
cargo test --workspace --target aarch64-linux-android --locked --no-run
```
