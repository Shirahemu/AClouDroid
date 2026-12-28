# `icloud-photos-facade`

Lifecycle-bound account/session and read-only iCloud Photos facade for the AClouDroid Rust suite.
Licensed under `GPL-3.0-only`.

## Architectural Role

`icloud-photos-facade` connects:

- `icloud-auth` (`WebAuthFlow`, `AuthOutcome`, `VerificationMethod`, `SecretPassword`)
- `icloud-session` (`SessionSeed`, `SessionHandle`, `ActiveSessionSnapshot`, `PublishPermit`, `SessionBinding`, `SessionStore`)
- `icloud-photos` (`PhotosServiceContext`, `PhotosTransport`, `PhotosService`)

behind a single typed, bounded, JNI-facing Rust contract (`AccountPhotosFacade`).

## Security & Lifecycle Invariants

- **Exclusive `execute_account_request_bounded` path:** Every authenticated CloudKit Photos JSON call runs exclusively through `SessionHandle::execute_account_request_bounded(&binding, ..., max_response_bytes, cancel)` with mandatory `(dsid, generation)` binding, pre-read `max_response_bytes` enforcement on `icloud_transport::Request`, and narrow typed `content_type` / `retry_after_secs` metadata (no raw `HeaderMap`). `icloud_photos::SessionCookieSet` is **never** used as a production credential provider.
- **Zero raw secrets exported across the facade boundary:** Raw cookies, HTTP headers, DSIDs, `ckdatabasews` endpoint URLs, and signed CDN URLs are never returned to callers or formatted in `Debug`/`Display`. Signed CDN URLs stay inside the facade's bounded, generation-scoped `MediaHandleRegistry` and are referenced externally only via opaque `MediaHandle` values.
- **Linearized auth-attempt epoch, opaque `AuthAttemptId`, & commit-point cancellation semantics:** `begin_sign_in` returns an opaque `AuthAttemptId` on `SecondFactorRequired`, which `request_sms_code` and `verify_second_factor` require so stale UI/JNI callbacks cannot drive a newer attempt. `begin_sign_in` checks cancellation and attempt currency under `auth_flow.lock()` **before** taking or mutating any pending flow, preventing a pre-registered stale attempt from clobbering a newer attempt's 2FA state. `begin_sign_in` registration, `cancel_sign_in`, `establish_seed_for_attempt` (including external `CancellationToken` check and `SessionHandle::establish`), `establish_seed`, and `logout` Phase 1 (`SessionHandle::begin_logout_local`) all linearize under `session_transition_lock` (never held across `.await`). External `CancellationToken` follows **commit-point semantics** for JNI/UI callers: cancellation before the pre-commit check blocks `SessionHandle::establish` (`Err(FacadeError::Cancelled)`), whereas once the irreversible synchronous commit has begun, a returned `Ok(SignInOutcome::Authenticated(_))` represents a committed active session that UI/JNI must consume rather than treating as cancelled without calling `logout()`. `logout` commits `CleanupPending` locally before releasing `session_transition_lock`, eliminating any race window with concurrent `establish_seed`. Stale `restore_session`/`refresh_session` errors never invalidate a newer active binding or cancel a newer auth attempt.
- **Atomic session snapshot & guarded lifecycle:** `prepare_photos_op`, `establish_seed`, and `restore_session` consume `SessionHandle::active_snapshot()` (atomic `(summary, binding, endpoints, client_id)` under one `state` lock) and install lifecycle state monotonically (`install_binding`). `refresh_session` error paths invalidate only the captured binding (`invalidate_if_matching`).
- **Scoped `PublishPermit` & concrete bounded media destination (no arbitrary callback under gate):**
  - `AccountPhotosFacade::download_media` accepts only the concrete, non-reentrant `BoundedMediaDestination` (`InMemory` or `StagedFile { temp_path, final_path }`), never an arbitrary caller `MediaSink` callback under `publish_gate`.
  - Streaming writes and `File::sync_all()` execute **outside** `PublishPermit`. The `!Send` `PublishPermit` is held ONLY across the final synchronous local publish step (`Bytes` move or atomic `fs::rename`), and same-thread re-entrancy into `SessionHandle` transitions fails closed with `SessionError::Conflict`.
  - Global lock order: `session_transition_lock` -> `auth_state` / `SessionHandle` (`publish_gate` -> `state` -> `store`) -> `FacadeLifecycleState`. Never held across `.await`, network I/O, or streaming.
  - On any download error, cancellation, or binding invalidation, staged `temp_path` files are removed in cleanup.
  - **Post-logout cleanup boundary:** A file whose atomic publication completed strictly *before* a subsequent `logout()` or account switch is not retroactively deleted by `download_media` (completed transfers and atomic renames are irreversible); generation-scoped cleanup of previously published artifacts is owned by platform/Android integration using `FacadeMediaDownloadResult::generation`.
- **Strict `CookieFree` CDN isolation:** Signed CDN downloads execute exclusively in `RequestScope::CookieFree` with `ResponseEncodingPolicy::IdentityOnly` and zero session credentials. CDN `403`/`410` responses return `PhotosError::SignedUrlExpired` (`FacadeError::should_refresh_media_handles() == true`) without revoking the active iCloud session.

## Explicit Scope & Limitations

- **Read-only Photos scope only:** No upload, modify, trash, recover, or expunge operations.
- **No JNI/FFI bindings yet:** This crate defines the typed, bounded Rust contract that a future JNI/UniFFI adapter will marshal to Kotlin.
- **Persistence error boundary (`WriteFailed` vs `CommitUncertain`):** `SessionStoreError::WriteFailed` (known-no-commit, proven unchanged durable state) preserves an `Active` session outside logout/revoke. Any `SessionStoreError::CommitUncertain` immediately invalidates `epoch`/binding, cancels auth/account/CDN operations, clears in-memory secrets/endpoints, enters `CleanupPending`, refuses to publish new seeds/DTOs, and blocks operations until `retry_cleanup()` succeeds.
- **First-APK cold-start policy:** No automatic `restore_session` of a persisted Apple session on cold start; cold start verifies cleanup (`CleanupPending` -> `retry_cleanup()`) before allowing explicit user-initiated sign-in (UI/JNI implement user-facing flows separately).
- **Flat regional cookie-store limitation:** Inherits `icloud-session`'s flat `CookieSet` policy: non-deletion `Set-Cookie` headers must explicitly carry regional root `Domain`, `Path=/`, and `Secure`, and must not carry positive `Max-Age` or future `Expires`.
- **Live Apple compatibility unverified:** All tests run offline against synthetic local fixtures with compile-time separated scripted clients.
