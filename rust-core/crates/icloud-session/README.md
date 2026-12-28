# `icloud-session`

Typed, concurrency-safe iCloud account/session state machine for the AClouDroid Rust suite.
Licensed under `GPL-3.0-only`.

## Scope and Invariants

- **Owned handle (no global pointer):** Callers own `SessionHandle<C, S>` values; multiple isolated sessions and accounts can coexist in the same process without shared mutable state.
- **Explicit region selection:** Each session handle is bound to `Region::Global` (`https://setup.icloud.com`) or `Region::MainlandChina` (`https://setup.icloud.com.cn`). Silent cross-region fallback is deliberately omitted; cross-region seeds, endpoints, or `421` responses fail closed.
- **Policy-validated endpoint discovery:** `/setup/ws/1/validate` and `/setup/ws/1/accountLogin` JSON payloads are bounded and parsed into `ValidatedSetupPayload`. Every discovered service URL (`ckdatabasews`, `drivews`, `docws`, `calendar`, `contacts`, `photosupload`) has trailing `/` and redundant `:443` stripped and is validated through `icloud_policy::validate(..., RequestScope::Session(region))`.
- **Deterministic cookies & flat-store scope/lifetime trade-off:** `CookieSet` stores only evidence-backed iCloud web session cookies (`X-APPLE-WEBAUTH-TOKEN`, `X-APPLE-WEBAUTH-HSA-TRUST`, `X-APPLE-WEBAUTH-VALIDATE`, `X-APPLE-WEBAUTH-USER`, `X-APPLE-WEBAUTH-LOGIN`, `X-APPLE-DS-WEB-SESSION-TOKEN`, and `X-APPLE-WEBAUTH-PCS-*`) in sorted `BTreeMap` order with quote stripping, RFC 2965 `$`-attribute skipping, duplicate cookie-name rejection in `Cookie` headers (aligned with Photos), duplicate `Set-Cookie` attribute rejection, and no generic public raw cookie export. Because `StoredSessionRecord` currently persists a flat regional `Cookie` header replayed across regional sibling hosts (`*.icloud.com` / `*.icloud.com.cn`), non-deletion `Set-Cookie` responses must explicitly prove regional root `Domain`, `Path=/`, and `Secure`, and must not carry positive `Max-Age` or future `Expires` (which cannot be enforced across flat header serialization without widening lifetime). **Compatibility trade-off:** live Apple responses that emit host-only cookies, narrower `Path` cookies, or positive `Max-Age`/`Expires` (such as long-lived `X-APPLE-WEBAUTH-HSA-TRUST`) will fail closed under this flat design until structured per-cookie scope/expiry metadata storage is introduced in a future phase. Routine cookie rotation persists atomically without bumping `generation` (preserving `docs/AGENTS.md` §5.3).
- **Staged restore, fail-closed cleanup & drop-safe single-flight refresh:** `restore_from_store()` stages credentials off-state until `/setup/ws/1/validate` succeeds and the captured lifecycle `epoch` still matches. `logout()` clears/zeroizes local secrets, cancels in-flight work, and enters `CleanupPending` even if persisting the cleanup marker fails; `retry_cleanup()` is scoped to `CleanupPending` and the active cleanup epoch under a single lock order (`state` -> `store`). Single-flight `refresh()` uses a drop-safe RAII `RefreshFlightGuard` with a unique `flight_id` so aborting a leader future wakes waiters and cleans up only its own flight slot.
- **Account + generation binding, atomic snapshot, scoped publication permit, bounded response metadata, atomic revocation & integration boundary:** Service crates (e.g., Photos) integrate exclusively through `SessionHandle::active_snapshot()` (atomic `(summary, binding, endpoints, client_id)` under one `state` lock), `SessionHandle::execute_account_request` / `execute_account_request_bounded(&binding, ..., max_response_bytes, cancel)` (enforcing `max_response_bytes` on `icloud_transport::Request` before buffering and returning narrow typed `content_type` and `retry_after_secs` without raw headers), `SessionHandle::acquire_publish_permit(&binding, &cancel)` returning a `!Send` scoped `PublishPermit` serialized against `logout()`, `401`/`421` revocation, and `establish()`/switch under `publish_gate -> state -> store` (never held across `.await`, network I/O, or streaming; same-thread re-entrancy into transitions fails closed with `SessionError::Conflict`), and `build_cookie_free_request(...)` for signed CDN/media transfers; raw authenticated `Request` construction is intentionally not exported. `execute_account_request` requires a `SessionBinding` (mandatory expected DSID + generation), rejects `CookieFree` redirect bodies (`final_scope != Session(region)`), cancels on logout/revocation/account switch, and discards stale responses before commit. Valid root-scoped auth-token deletion on `200` (`Secure`, explicit regional root `Domain`, `Path=/`, `Max-Age=0`/`Expires <= now`) and confirmed `401`/`421` responses across refresh, account requests, and restore atomically invalidate the current binding/epoch, cancel in-flight operations, zeroize local secrets, and durably clear the stored record (entering `CleanupPending` if store clearing fails), while never touching a newer session; `429` and `5xx` are never treated as revocation. Host-only or narrower `Domain`/`Path`/non-`Secure` deletions never delete root regional cookies. Local cancellation stops waiting, aborts the local HTTP/TLS stream, and prevents stale local commits, but cannot un-send bytes already transmitted onto the network or undo server-side side effects already processed by Apple.
- **Scope separation:** `build_cookie_free_request()` uses `RequestScope::CookieFree` and never attaches session cookies or account headers, even while a session is active.
- **UI-safe summary & redaction:** `SessionSummary` contains only non-secret readiness flags, `state`, `region`, and `generation`. `Debug` and `Display` redact cookies, DSIDs, tokens, and raw Apple payloads. Owned secret buffers are zeroized on drop via `zeroize`, with the caveat that copies created inside third-party HTTP/TLS/allocator buffers cannot be erased by this crate.
- **Storage boundary (`WriteFailed` vs `CommitUncertain`) & first-APK cold-start policy:** `SessionStore` defines atomic-write and durable-cleanup-marker (`CleanupPending`) semantics matching `docs/PRIVACY.md`. `SessionStoreError` distinguishes `WriteFailed` (known-no-commit: pre-rename failure where previous durable state is proven unchanged, allowing an `Active` session to remain intact outside logout/revoke) from `CommitUncertain` (post-rename `fsync`/confirmation failure where durable state cannot be proven). On any `CommitUncertain` under `publish_gate.write() + state.lock()`, `SessionHandle` immediately invalidates `epoch`/binding, cancels active operations, clears in-memory secrets/endpoints, enters `CleanupPending`, best-effort marks cleanup pending, refuses to publish the new seed/DTO, and blocks `restore_from_store`/`establish`/operations until `retry_cleanup()` succeeds. **First-APK cold-start policy:** no automatic restore of a persisted Apple session on cold start; cold start verifies cleanup (`CleanupPending` -> `retry_cleanup()`) before allowing new sign-in (UI/JNI implement user-facing flows separately). `InMemorySessionStore` is for synthetic tests only and does **not** persist across process restarts; Android Keystore-backed encrypted persistence is a later platform integration task. Plaintext persistence is forbidden.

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
