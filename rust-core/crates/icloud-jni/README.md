# `icloud-jni`

Audited JNI 1.6 C-ABI `cdylib` (and `rlib` for synthetic Rust integration tests) bridging
`icloud-photos-facade::AccountPhotosFacade` and `icloud-session::SessionStore` to Kotlin
(`android-suite/jni-bridge`).

## Key Invariants

- **Zero external JNI crates / No UniFFI**: Uses a minimal, audited JNI 1.6 C-ABI table
  (`src/jni_abi.rs`) with `#[forbid(unsafe_code)]` on every other module (`bridge`, `error`,
  `handles`, `protocol`, `store_worker`).
- **ABI Handshake**: Verifies `JNI_ABI_MAJOR` (`1`), `JNI_ABI_MINOR` (`0`), and
  `DTO_SCHEMA_VERSION` (`1`) before any bridge instance is used.
- **Opaque Handles**:
  - `ownerId` (`u64`): monotonic per-bridge owner handle; `close` is idempotent and invalidates
    all operations, 2FA attempts, media handles, Tokio workers, and JNI global refs.
  - `OpaqueAuthAttemptHandleDto`: `(ownerId, attemptId, sessionGeneration)` binding 2FA SMS
    and verification calls to the exact pending attempt.
  - `OpaqueMediaHandleDto`: `(ownerId, generation, tokenId, variant)` referencing signed CDN
    URLs that never leave Rust.
- **Strict UTF-8 JSON DTO (`<= 1 MiB`) + Separate Bounded Secret `ByteArray`s**:
  - All JSON crosses JNI as `jbyteArray` (never Modified UTF-8 `jstring`).
  - Secrets (`appleId`, `password`, 2FA `code`, `dsid`, `cookieHeader`) cross as separate
    bounded `jbyteArray` arguments and are wrapped in `Zeroizing` / `SecretPassword` / `SecretValue`.
  - Zero logging (`println!`, `eprintln!`, `tracing`), zero raw URLs, headers, or cookies.
- **Panic / Exception Boundary**:
  - Every `extern "system"` entry point catches panics via `catch_unwind` and returns a static
    `INTERNAL_PANIC` JSON envelope.
  - Every Rust -> Kotlin `SessionStore` callback checks `ExceptionCheck`, clears pending
    exceptions with `ExceptionClear`, and maps fail-closed to `SessionStoreError`.
- **Bounded Queues & Blocking Store Worker without Reentrancy**:
  - Per-bridge bounded concurrency semaphore (`try_acquire_owned` -> `QUEUE_FULL`).
  - Dedicated single-threaded `StoreWorker` with bounded `sync_channel` and thread-local
    `CallbackReentrancyGuard` rejecting reentrant JNI calls with `REENTRANCY_DENIED`.
- **Exact Commit-Point Cancellation Semantics**:
  - Cancellation before commit-point aborts and returns `CANCELLED`.
  - Cancellation after commit-point returns `ok = true, committed = true, cancelledAfterCommit = true`
    so callers never silently discard a committed session or atomic file publish.

See `docs/JNI_INTERFACE_MATRIX.md` for the complete cross-agent contract.
