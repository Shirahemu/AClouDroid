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
| `SessionStoreError` | `SessionStoreError` | `READ_FAILED`, `WRITE_FAILED` (proven no-commit), `COMMIT_UNCERTAIN` (strictly typed uncertain replace/fsync/intent-delete), `CLEANUP_FAILED` — non-sensitive messages only, never raw exceptions/paths/secrets. |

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

### Private No-Backup Location, Locking & Atomic Durability

- Root directory: `File(context.applicationContext.noBackupFilesDir, "acloudroid_secure_session/<storeScope>")`, excluded from Android Auto Backup and cloud backup.
- **Single-owner & stable cross-process locking**:
  - `AndroidKeystoreSessionStore.create(context, storeScope)` returns a canonical single-owner instance per `(canonicalStorageDir, storeScope)` within the process.
  - Every operation acquires a two-tier exclusive lock: (1) a process-wide canonical `ReentrantLock` keyed by the canonical `storageDir` path (preventing interleaving across separate instances and avoiding JVM `OverlappingFileLockException`), and (2) an exclusive POSIX `FileLock` on a **stable parent-anchored lock file** (`<noBackupFilesDir>/.acloudroid_secure_session.<storeScope>.lock`) that exists independently of whether `storageDir` has been created yet, closing the missing-`storageDir` cross-process race window between cleanup and create/save.
  - Both Keystore key operations (`encrypt`, `decrypt`, `deleteKey`, `hasKey`) and file operations execute under this single lock so saves, marker checks, temp sweeps, and cleanup/key-deletion cannot interleave.
  - **First-APK single-process policy & OS lock unavailability**: AClouDroid suite apps run in a single owner process by default (no `android:process` services sharing a session store); the stable parent-anchored `FileLock` additionally serializes any same-UID secondary process while Android Keystore keys remain UID-scoped. If the OS `FileLock` cannot be acquired, cleanup operations fail closed in-process (`quarantined = true`, returning `CLEANUP_FAILED` for retry once the lock is available) without performing destructive fallbacks outside OS lock ownership, and no cross-process guarantee is claimed while the OS lock is unavailable. Post-block lock-close errors never downgrade an already-confirmed durable commit or cleanup into a new destructive attempt, and stale-epoch cleanup calls remain pure no-ops.
- **Strict `NOFOLLOW_LINKS` probing without decrypt**:
  - Presence checks for `cleanup.pending`, `commit.intent`, and `session.v1.enc` use `Files.readAttributes(..., BasicFileAttributes, LinkOption.NOFOLLOW_LINKS)` instead of `Files.exists()`. Only a genuine `NoSuchFileException` is treated as absent; `AccessDeniedException`, `ENOTDIR`, symlinks/non-regular entries, and I/O errors fail closed without calling `decrypt()`.
  - Any pending `cleanup.pending` or `commit.intent` marker (or in-process quarantine) fails closed without calling `decrypt()` and without auto-creating any Keystore key.
- **Durable intent marker (`commit.intent`), durable parent creation & atomic write sequence**:
  1. On first write, missing ancestor directories are created step-by-step from shallowest to deepest, calling `fsync` on every newly created directory and its parent.
  2. Write full envelope to unique `.tmp.<uuid>.staging` file (`CREATE_NEW`) and `FileChannel.force(true)`.
  3. **Pre-arm durable `commit.intent`** (`temp -> fsync(file) -> ATOMIC_MOVE -> fsync(dir)`) **before** any irreversible replace. If pre-arming fails, `session.v1.enc` is **never** replaced and `WRITE_FAILED` is returned (or `COMMIT_UNCERTAIN` if an armed intent cannot be cleanly disarmed).
  4. **Irreversible replace**: `Files.move(staging, session.v1.enc, ATOMIC_MOVE, REPLACE_EXISTING)` followed by `fsync(storageDir)`.
  5. **Clear `commit.intent` only after durable replace confirmation**: `Files.delete(commit.intent)` followed by `fsync(storageDir)`.
- **Strict `WRITE_FAILED` vs `COMMIT_UNCERTAIN`, commit boundary & independent key destruction**:
  - `WRITE_FAILED` is returned **only** when it is proven that no replace occurred and the prior committed record is unchanged.
  - `COMMIT_UNCERTAIN` is returned whenever replace may have occurred, post-rename `fsync(dir)` failed, removing `commit.intent` failed, or any commit durability doubt exists. Explicit commit-phase markers ensure a post-block lock-close exception never turns a durably confirmed replace+disarm into `WRITE_FAILED` and never downgrades `COMMIT_UNCERTAIN` into `WRITE_FAILED`.
  - On `COMMIT_UNCERTAIN` — and equally on any marker-write or file-deletion failure inside `markCleanupPending()` or `completeCleanup()` — the store independently attempts Keystore key alias destruction + absence verification (`!hasKey()`), while still returning `COMMIT_UNCERTAIN` or `CLEANUP_FAILED` until durable cleanup is fully confirmed.
  - If **all persistent barriers** (marker-write, file-delete, and key-destruction) fail simultaneously, this module does **not** claim a post-process-death guarantee; in-process quarantine blocks the live process, and recovery across process death relies on `ColdStartCleanupGate` (or Android app-storage reset per `docs/PRIVACY.md`).
- **Temporary first-APK cold-start cleanup gate (`ColdStartCleanupGate`)**:
  - As a temporary integration policy for the first APK, cold start does **not** restore a saved session. `ColdStartCleanupGate` starts **closed** (`isSignInAllowed()` returns `Success(false)` even if ciphertext exists on disk without a marker), serializes `prepareForFreshSignIn()`, `retryCleanup()`, and `isSignInAllowed()`, and opens **only** after a verified full durable cleanup succeeds.
  - Any cleanup failure or subsequent pending marker keeps the gate closed until `retryCleanup()` succeeds. This gate is a storage-layer primitive only and does not promise UI or JNI implementation in this module.
- **Epoch-scoped cleanup**: `AndroidKeystoreSessionStore.currentEpoch()` and `completeCleanupIfEpoch(expectedEpoch)` prevent stale failure/cleanup retries from an older epoch from disturbing a newer committed session.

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
   - `SessionStoreError.WRITE_FAILED` <-> `SessionStoreError::WriteFailed` (proven no-commit; prior record unchanged)
   - `SessionStoreError.COMMIT_UNCERTAIN` <-> `SessionStoreError::CommitUncertain` (or fail-closed transition into `CleanupPending` until the Rust enum adds `CommitUncertain`, without propagating raw error strings)
   - `SessionStoreError.CLEANUP_FAILED` <-> `SessionStoreError::CleanupFailed`
   - Any unexpected JNI/runtime throwable on the boundary must be caught and mapped fail-closed to the corresponding `SessionStoreError` variant (`COMMIT_UNCERTAIN` on ambiguous save outcomes) without propagating exception messages or stack traces.
3. **Secret handoff across JNI:**
   - Pass `dsid` and `cookie_header` as UTF-8 `jbyteArray` (never `jstring`), copy into `SecretBytes` / Rust `SecretValue`, and immediately zeroize both the temporary JNI `ByteArray` and the Kotlin `StoredSessionRecord` (`record.close()`) before returning from the bridge call.
   - `region` maps by exact wire byte (`0x01` = `Region::Global`, `0x02` = `Region::MainlandChina`); unknown values fail closed.
   - `generation` maps as a non-negative 64-bit integer (`jlong >= 0` <-> `u64`).
4. **Single-owner lifecycle, lock ordering & concurrency:**
   - The JNI bridge must obtain the store via `AndroidKeystoreSessionStore.create(appContext, scope)` once and retain that single canonical handle; it must never construct competing store instances over the same scope or bypass the canonical lock.
   - Rust `SessionHandle` maintains the single lock order `SessionInner::state -> SessionStore`. The bridge must never re-enter `SessionHandle` from inside a `SessionStore` callback.
   - `AndroidKeystoreSessionStore` serializes all file and Keystore operations under the canonical scope lock + OS `FileLock`, so concurrent calls from multiple Rust/Kotlin threads (or secondary same-UID processes) cannot observe torn state or interleave saves with cleanup.
   - **Uncertain commit alignment**: `saveAtomic` returns `SessionStoreError.COMMIT_UNCERTAIN` (never `WRITE_FAILED`) whenever replace, post-rename `fsync(dir)`, or `commit.intent` deletion is uncertain, and has already entered `CleanupPending` quarantine. Future Rust/JNI integration must treat `COMMIT_UNCERTAIN` as fail-closed `CleanupPending` and route through verified `completeCleanup()` / `retry_cleanup()` before permitting sign-in.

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
