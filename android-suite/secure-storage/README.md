# AClouDroid `:secure-storage` — Android Keystore Session Store

`android-suite/secure-storage` is a standalone Android library (`app.acloudroid.suite.securestorage`) implementing per-app, Android Keystore-backed encrypted session persistence compatible with the Rust `icloud_session::SessionStore` contract (`rust-core/crates/icloud-session/src/store.rs`).

This module is strictly a storage primitive:

- Declares **zero** Android permissions, **zero** exported components, and **zero** backup hooks.
- Has **zero** logging (`android.util.Log`, `println`, stack traces), **zero** key/session export APIs, **zero** shared keys (`sharedUserId` is forbidden), **zero** networking, and **zero** third-party SDKs (including no `EncryptedSharedPreferences` / Tink).
- Does **not** modify the legacy `app/` shell or include JNI bindings; JNI/UniFFI bridging is a separate future integration task.

## Rust `SessionStore` Compatibility

| Rust (`icloud_session::store`) | Kotlin (`app.acloudroid.suite.securestorage`) | Semantics |
| --- | --- | --- |
| `SessionStore::save_atomic` | `SessionStore.saveAtomic(record)` | Fails closed (`WRITE_FAILED`) if cleanup is pending, record is closed/invalid, or crypto/IO fails; leaves prior committed session intact. |
| `SessionStore::load` | `SessionStore.load()` | Returns `Success(null)` when cleanup is pending or no session exists; fails closed (`READ_FAILED`) on corrupt envelope/tag, missing/invalidated key, or I/O error. |
| `SessionStore::mark_cleanup_pending` | `SessionStore.markCleanupPending()` | Atomically and durably persists `cleanup.pending` **before** deleting ciphertext and staging temp files; fails closed (`CLEANUP_FAILED`) on any error. |
| `SessionStore::complete_cleanup` | `SessionStore.completeCleanup()` | Deletes ciphertext, staging temp files, and the per-app Keystore key **before** removing `cleanup.pending`; idempotent on clean stores; fails closed (`CLEANUP_FAILED`) leaving marker intact for retry. |
| `SessionStore::is_cleanup_pending` | `SessionStore.isCleanupPending()` | Reads the durable `cleanup.pending` marker from disk; fails closed (`READ_FAILED`) on filesystem error. |
| `StoredSessionRecord` | `StoredSessionRecord` (`AutoCloseable`) | `region`, `dsid` (`SecretBytes`), `generation` (`Long >= 0`), `cookieHeader` (`SecretBytes`), `clientId` (`String`). All secret fields redacted in `toString()`. |
| `SessionStoreError` | `SessionStoreError` | `READ_FAILED`, `WRITE_FAILED`, `CLEANUP_FAILED` with non-sensitive messages (never secrets, aliases, crypto stack traces, or paths). |

## Cryptography, Envelope & Storage Invariants

### Per-App Android Keystore Key

- Provider: `AndroidKeyStore`, algorithm `AES/GCM/NoPadding`, 256-bit key.
- Alias: `app.acloudroid.suite.securestorage.v1.<storeScope>` (automatically UID-scoped by Android Keystore to the installing app).
- `setRandomizedEncryptionRequired(true)` guarantees Android Keystore generates a fresh 12-byte IV on every `saveAtomic` and rejects caller-supplied IVs.
- Key material is non-exportable (`SecretKey.encoded == null`) and is never shared across apps.
- `load()` never auto-creates a missing key; `saveAtomic()` never silently replaces a permanently invalidated key without explicit `markCleanupPending()` + `completeCleanup()`.

### Authenticated Versioned Envelope

Only the binary envelope ciphertext is persisted to disk:

```
Offset   Size     Field
[0..4)   4 B      Magic "ACSS" (0x41 0x43 0x53 0x53)
[4]      1 B      Envelope version (0x01)
[5]      1 B      Cipher suite (0x01 = AES-256-GCM, 96-bit IV, 128-bit tag)
[6]      1 B      IV length (12)
[7]      1 B      GCM tag length (16)
[8..20)  12 B     Fresh Keystore-generated IV/nonce
[20..N)  >= 16 B  AES-GCM ciphertext || 16-byte authentication tag (capped at 64 KiB)
```

- **GCM AAD**: `header[0..20) || UTF-8("app.acloudroid.suite.securestorage:v1:<storeScope>")`. Tampering with the magic, version, cipher suite, lengths, IV, ciphertext, tag, or transplanting ciphertext across store scopes fails GCM verification and returns `READ_FAILED`.
- **Plaintext payload** (inside ciphertext): binary big-endian framing (`version`, `region`, `generation`, length-prefixed `dsid`, `clientId`, `cookieHeader`) encoded/decoded directly on `ByteArray` buffers without intermediate `String` copies of secrets.

### Private No-Backup Location & Atomic Durability

- Root directory: `File(context.applicationContext.noBackupFilesDir, "acloudroid_secure_session/<storeScope>")`, excluded from Android Auto Backup and cloud backup.
- Atomic durable write sequence:
  1. Write full envelope to unique `.tmp.<uuid>.staging` file (`CREATE_NEW`).
  2. `FileChannel.force(true)` (`fsync` file data + metadata).
  3. `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)` onto `session.v1.enc` (or `cleanup.pending`).
  4. `fsync` parent directory.
- On interrupted `saveAtomic`, any prior `session.v1.enc` remains intact and orphan `.tmp.*.staging` files are ignored by `load()` and swept on subsequent save or cleanup.
- On interrupted logout, `cleanup.pending` is already durably committed before deletion begins, so restarts stay in `CleanupPending` until `completeCleanup()` succeeds.

## Transient Secret Minimization & Managed Memory Limits

To minimize in-memory exposure of `cookieHeader` and `dsid`:

- `StoredSessionRecord` stores `dsid` and `cookieHeader` in `SecretBytes` (`AutoCloseable`) instead of immutable Kotlin/Java `String` objects.
- `SessionPayloadCodec` serializes and deserializes directly to/from `ByteArray` buffers, and `AndroidKeystoreSessionStore` zeroes plaintext `ByteArray` buffers in `finally` blocks immediately after encryption or decryption.
- Callers should wrap loaded records in `record.use { ... }` so `SecretBytes.close()` overwrites heap buffers as soon as handoff completes.

**Managed runtime limitations (JVM / ART):**

- Explicit `ByteArray.fill(0)` is best-effort defense-in-depth, **not** a cryptographic memory-erasure guarantee.
- ART's concurrent copying/compacting garbage collectors (CC/CMC) may relocate `ByteArray` objects before `close()` executes, leaving residual copies in reclaimed heap pages until overwritten or process exit.
- JCA/Conscrypt `Cipher` internals, Binder/Keystore IPC buffers, and kernel/device memory are outside this library's direct zeroization control, and rooted devices or privileged memory dumps remain out of threat-model scope.

## Future Rust / JNI Bridge Contract

This module intentionally contains **no JNI code**. When a future integration phase bridges Rust `icloud_session::SessionStore` to `AndroidKeystoreSessionStore`, the bridge must uphold the following contract:

1. **Method mapping (1:1 synchronous calls on a dedicated blocking/IO thread):**
   - `save_atomic(record)` -> `saveAtomic(record)`
   - `load()` -> `load()`
   - `mark_cleanup_pending()` -> `markCleanupPending()`
   - `complete_cleanup()` -> `completeCleanup()`
   - `is_cleanup_pending()` -> `isCleanupPending()`
2. **Error mapping (no exception text crossing JNI):**
   - `SessionStoreError.READ_FAILED` <-> `SessionStoreError::ReadFailed`
   - `SessionStoreError.WRITE_FAILED` <-> `SessionStoreError::WriteFailed`
   - `SessionStoreError.CLEANUP_FAILED` <-> `SessionStoreError::CleanupFailed`
   - Any unexpected JNI/runtime throwable on the boundary must be caught and mapped fail-closed to the corresponding `SessionStoreError` variant without propagating exception messages or stack traces.
3. **Secret handoff across JNI:**
   - Pass `dsid` and `cookie_header` as UTF-8 `jbyteArray` (never `jstring`), copy into `SecretBytes` / Rust `SecretValue`, and immediately zeroize both the temporary JNI `ByteArray` and the Kotlin `StoredSessionRecord` (`record.close()`) before returning from the bridge call.
   - `region` maps by exact wire byte (`0x01` = `Region::Global`, `0x02` = `Region::MainlandChina`); unknown values fail closed.
   - `generation` maps as a non-negative 64-bit integer (`jlong >= 0` <-> `u64`).
4. **Lock ordering & concurrency:**
   - Rust `SessionHandle` maintains the single lock order `SessionInner::state -> SessionStore`. The bridge must never re-enter `SessionHandle` from inside a `SessionStore` callback.
   - `AndroidKeystoreSessionStore` serializes all storage operations internally, so concurrent calls from multiple Rust/Kotlin threads cannot observe torn state or corrupt cleanup transitions.

## Testing Separation & Verification Commands

Tests are strictly separated by execution boundary:

- **`src/test` (JVM unit tests)**: Uses `JvmFakeKeystoreAeadProvider` (isolated to `src/test`, never in `src/main`) and `FaultInjectingFileStorageOps` to verify AES-GCM envelope framing, corrupt tag/ciphertext/header/AAD transplant, unavailable/invalidated/revoked keys, interrupted saves/logouts, cleanup retries, multi-threaded races, redaction, and static boundary audits.
- **`src/androidTest` (Real Android instrumentation tests)**: Exercises `AndroidKeystoreSessionStore.create(context, ...)` directly against the real `AndroidKeyStore` provider and `context.noBackupFilesDir` on an Android device or emulator.

Run from the repository root (requires JDK 25 and Android SDK `platforms;android-37.0`, `build-tools;36.0.0`, `build-tools;37.0.0`):

```sh
./gradlew -p android-suite --no-daemon :secure-storage:assembleDebug :secure-storage:assembleRelease
./gradlew -p android-suite --no-daemon :secure-storage:testDebugUnitTest
./gradlew -p android-suite --no-daemon :secure-storage:lintDebug
./gradlew -p android-suite --no-daemon :secure-storage:assembleDebugAndroidTest
./gradlew -p android-suite --no-daemon :secure-storage:connectedDebugAndroidTest
```
