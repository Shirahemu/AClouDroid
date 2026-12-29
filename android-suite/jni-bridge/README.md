# AClouDroid `:jni-bridge` — Typed Kotlin JNI Wrapper

`android-suite/jni-bridge` is a standalone Android library (`app.acloudroid.suite.jnibridge`)
providing the typed Kotlin wrapper over the Rust `icloud-jni` `cdylib` (`libicloud_jni.so`).

## Architectural Boundaries

- Declares **zero** Android permissions, **zero** exported components, and **zero** backup hooks.
- Has **zero** logging (`android.util.Log`, `println`, `System.out`, `printStackTrace`),
  **zero** UniFFI, and **zero** third-party runtime dependencies.
- Does **not** modify `:secure-storage`, `:photos`, `:design`, `icloud-transport`, or
  `icloud-session`.
- Enforces:
  - Explicit ABI & DTO schema handshake on `JniBridgeClient.create(...)`.
  - Strict UTF-8 JSON DTOs bounded to `1 MiB` (`StrictJsonCodec`).
  - Separate bounded `ByteArray` secret arguments with best-effort zeroization (`ZeroizableBytes`).
  - Trusted-root `StagedFile` media downloads via safe ASCII `artifactKey` only (UI never passes
    arbitrary filesystem paths).
  - Dedicated bounded blocking worker pool, UI/main-thread blocking rejection
    (`MAIN_THREAD_BLOCKED`), and callback reentrancy rejection (`REENTRANCY_DENIED`).
  - Exact pre-commit vs post-commit cancellation semantics (`BridgeResult.CommittedAfterCancel`).

See `docs/JNI_INTERFACE_MATRIX.md` (Draft) for cross-agent interface alignment and verification
commands.
