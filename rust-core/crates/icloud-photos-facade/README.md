# `icloud-photos-facade`

Lifecycle-bound account/session and read-only iCloud Photos facade for the AClouDroid Rust suite.
Licensed under `GPL-3.0-only`.

## Architectural Role

`icloud-photos-facade` connects:

- `icloud-auth` (`WebAuthFlow`, `AuthOutcome`, `VerificationMethod`, `SecretPassword`)
- `icloud-session` (`SessionSeed`, `SessionHandle`, `SessionBinding`, `SessionStore`)
- `icloud-photos` (`PhotosServiceContext`, `PhotosTransport`, `PhotosService`, `MediaSink`)

behind a single typed, bounded, JNI-facing Rust contract (`AccountPhotosFacade`).

## Security & Lifecycle Invariants

- **Exclusive `execute_account_request` path:** Every authenticated CloudKit Photos JSON call runs exclusively through `SessionHandle::execute_account_request(&binding, ...)` with mandatory `(dsid, generation)` binding. `icloud_photos::SessionCookieSet` is **never** used as a production credential provider.
- **Zero raw secrets exported across the facade boundary:** Raw cookies, HTTP headers, DSIDs, `ckdatabasews` endpoint URLs, and signed CDN URLs are never returned to callers or formatted in `Debug`/`Display`. Signed CDN URLs stay inside the facade's bounded, generation-scoped `MediaHandleRegistry` and are referenced externally only via opaque `MediaHandle` values.
- **Atomic publication synchronized with session transitions:** Active `(dsid, generation)` binding and cooperative cancellation are checked at operation start, per CDN chunk, and atomically at the final publish step via `SessionHandle::try_commit_bound` (`BindingCheckedMediaSink::commit` for atomic media sinks and `finalize_op` for JSON/handle-registry publication). Synchronization covers only the final synchronous publication step (never network I/O or streaming), guaranteeing that `logout`, confirmed `401`/`421` revocation, and account switches cannot complete mid-publish and stale results can never commit.
- **Strict `CookieFree` CDN isolation:** Signed CDN downloads execute exclusively in `RequestScope::CookieFree` with `ResponseEncodingPolicy::IdentityOnly` and zero session credentials. CDN `403`/`410` responses return `PhotosError::SignedUrlExpired` (`FacadeError::should_refresh_media_handles() == true`) without revoking the active iCloud session.
- **Explicit region & endpoint validation:** Cross-region `SessionSeed`s, non-`ckdatabasews` endpoints, URLs with non-root paths/queries, missing `ck_database` endpoints (`FacadeError::PhotosEndpointUnavailable`), and JSON responses downgraded to `CookieFree` fail closed.

## Explicit Scope & Limitations

- **Read-only Photos scope only:** No upload, modify, trash, recover, or expunge operations.
- **No JNI/FFI bindings yet:** This crate defines the typed, bounded Rust contract that a future JNI/UniFFI adapter will marshal to Kotlin.
- **No transport metadata expansion:** `icloud-transport` and `SessionHttpResponse` metadata are intentionally unchanged pending separate coordinator approval (`ApiResponse::content_type` and `ApiResponse::retry_after_secs` remain `None` on JSON responses routed through `SessionHandle::execute_account_request`).
- **Flat regional cookie-store limitation:** Inherits `icloud-session`'s flat `CookieSet` policy: non-deletion `Set-Cookie` headers must explicitly carry regional root `Domain`, `Path=/`, and `Secure`, and must not carry positive `Max-Age` or future `Expires`. Live Apple responses that emit host-only cookies, narrower `Path` cookies, or positive `Max-Age`/`Expires` fail closed until structured per-cookie scope/expiry storage is introduced.
- **Live Apple compatibility unverified:** All tests run offline against synthetic local fixtures with compile-time separated scripted clients.
