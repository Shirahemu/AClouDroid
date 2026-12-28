package app.acloudroid.suite.securestorage.integration

import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.SessionStoreResult
import app.acloudroid.suite.securestorage.StoredSessionRecord

/**
 * Provisional JNI callback status codes pending final cross-agent JNI interface matrix sign-off.
 *
 * Kept explicit and non-overlapping so JNI callers can map every outcome fail-closed without
 * relying on JVM exceptions crossing the native boundary.
 */
object NativeCallbackStatus {
    const val OK: Int = 0
    const val READ_FAILED: Int = 1
    const val WRITE_FAILED: Int = 2
    const val COMMIT_UNCERTAIN: Int = 3
    const val CLEANUP_FAILED: Int = 4

    // Provisional tri-state encoding for isCleanupPending(): Int
    const val CLEANUP_NOT_PENDING: Int = 0
    const val CLEANUP_IS_PENDING: Int = 1
    const val CLEANUP_STATUS_READ_FAILED: Int = 2

    // Draft JNI load(): ByteArray wire framing tags:
    //   [0x00] = NONE (no session present / no-restore)
    //   [0x01] = RECORD (reserved for framed record payload; NEVER emitted under first-APK no-restore)
    //   [0x02] = READ_FAILED (probe/storage error or reentry)
    const val LOAD_TAG_NONE: Byte = 0x00
    const val LOAD_TAG_RECORD: Byte = 0x01
    const val LOAD_TAG_READ_FAILED: Byte = 0x02
}

/**
 * Fail-closed parsed outcome of a binary-framed `load(): ByteArray` response under the
 * first-APK cold-start no-restore policy.
 */
enum class NativeLoadFrameOutcome {
    NONE,
    READ_FAILED,
}

/**
 * Strict fail-closed validator for binary `load()` frames crossing the JNI boundary.
 *
 * - Exact 1-byte `[0x00]` -> [NativeLoadFrameOutcome.NONE]
 * - Exact 1-byte `[0x02]` -> [NativeLoadFrameOutcome.READ_FAILED]
 * - Empty frame, trailing bytes, unknown tag, or unexpected `[0x01]` record frame under
 *   no-restore policy -> fail-closed [NativeLoadFrameOutcome.READ_FAILED].
 */
object NativeLoadFrameValidator {
    fun parseNoRestoreFrame(frame: ByteArray): NativeLoadFrameOutcome {
        if (frame.size != 1) return NativeLoadFrameOutcome.READ_FAILED
        return when (frame[0]) {
            NativeCallbackStatus.LOAD_TAG_NONE -> NativeLoadFrameOutcome.NONE
            NativeCallbackStatus.LOAD_TAG_READ_FAILED -> NativeLoadFrameOutcome.READ_FAILED
            else -> NativeLoadFrameOutcome.READ_FAILED
        }
    }
}

/**
 * Draft JNI callback interface aligned with the JNI agent's preliminary proposal:
 * - Executed on a dedicated blocking worker thread.
 * - Strictly non-reentrant.
 * - **Buffer ownership for [saveAtomic]**: the caller transfers ownership of transient `dsid`,
 *   `cookieHeader`, and `clientId` byte arrays to the callback invocation. Implementations MUST
 *   use them before wiping and unconditionally zeroize all three arrays in `finally` on every
 *   exit path (including early reject, reentry, `WRITE_FAILED`, `COMMIT_UNCERTAIN`, `Throwable`,
 *   and `OK`). Callers must NOT reuse those arrays after [saveAtomic] returns.
 * - No `Throwable` may escape across JNI: any `Throwable` on [saveAtomic] maps to
 *   `COMMIT_UNCERTAIN` (`CleanupPending`), and any failure/throwable on cleanup maps to
 *   `CLEANUP_FAILED` (`CleanupPending`).
 */
interface SessionStoreNativeCallback {
    fun saveAtomic(
        regionCode: Int,
        generation: Long,
        dsid: ByteArray,
        cookieHeader: ByteArray,
        clientId: ByteArray,
    ): Int

    /**
     * Binary-framed load response (`[0x00]` = none, `[0x01]` = record, `[0x02]` = read failed).
     * Under the first-APK cold-start no-restore policy, never emits `[0x01]` and never calls
     * Keystore `decrypt()`.
     */
    fun load(): ByteArray

    fun markCleanupPending(): Int

    fun completeCleanup(): Int

    fun isCleanupPending(): Int
}

/**
 * Fail-closed adapter implementing the draft [SessionStoreNativeCallback] over
 * [ColdStartSessionCoordinator] and [KeystoreSessionBridge].
 *
 * Enforces:
 * - Non-reentry via a per-thread guard (reentry fails closed without clearing outer state).
 * - Guaranteed zeroization of caller-owned transient `dsid`, `cookieHeader`, and `clientId`
 *   input arrays on **all** exit paths of [saveAtomic] (after use, never before use).
 * - Strict validation of `regionCode: Int` (`0x01` / `0x02`) and `clientId: ByteArray`
 *   (ASCII identifier bytes, max 64 bytes per `StoredSessionRecord` — note 128 vs 64 blocker
 *   with Rust `icloud-photos` documented in `INTEGRATION.md`).
 * - Cold-start gate & `CleanupPending` preservation on all uncertain outcomes and `Throwable`s.
 */
class KeystoreNativeCallbackAdapter(
    private val coordinator: ColdStartSessionCoordinator,
    private val sessionBridge: KeystoreSessionBridge,
) : SessionStoreNativeCallback {

    private val inCallback = ThreadLocal.withInitial { false }

    override fun saveAtomic(
        regionCode: Int,
        generation: Long,
        dsid: ByteArray,
        cookieHeader: ByteArray,
        clientId: ByteArray,
    ): Int {
        var acquiredGuard = false
        try {
            if (inCallback.get() == true) {
                return NativeCallbackStatus.COMMIT_UNCERTAIN
            }
            inCallback.set(true)
            acquiredGuard = true

            val regionWire = validateRegionCode(regionCode)
                ?: return NativeCallbackStatus.WRITE_FAILED
            if (generation < 0L) {
                return NativeCallbackStatus.WRITE_FAILED
            }
            val clientIdString = decodeValidatedAsciiClientId(clientId)
                ?: return NativeCallbackStatus.WRITE_FAILED

            return when (
                val res = coordinator.saveSessionFromNativeBoundary(
                    regionWireCode = regionWire,
                    dsidUtf8 = dsid,
                    generation = generation,
                    cookieHeaderUtf8 = cookieHeader,
                    clientId = clientIdString,
                )
            ) {
                is IntegrationResult.Success -> NativeCallbackStatus.OK
                is IntegrationResult.Failure -> when (res.error) {
                    IntegrationErrorCode.SESSION_WRITE_FAILED,
                    IntegrationErrorCode.INVALID_INPUT,
                    IntegrationErrorCode.GATE_CLOSED,
                    IntegrationErrorCode.CLEANUP_PENDING,
                    IntegrationErrorCode.GENERATION_MISMATCH,
                    -> NativeCallbackStatus.WRITE_FAILED
                    IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN,
                    IntegrationErrorCode.CLEANUP_FAILED,
                    IntegrationErrorCode.IO_FAILED,
                    IntegrationErrorCode.OWNER_CONFLICT,
                    IntegrationErrorCode.SESSION_READ_FAILED,
                    IntegrationErrorCode.STALE_EPOCH,
                    IntegrationErrorCode.QUOTA_EXCEEDED,
                    IntegrationErrorCode.CHUNK_LIMIT_EXCEEDED,
                    IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                    IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    -> {
                        ensureCleanupPendingBestEffort()
                        NativeCallbackStatus.COMMIT_UNCERTAIN
                    }
                }
            }
        } catch (_: Throwable) {
            // Draft JNI contract: any Throwable during saveAtomic -> CommitUncertain + CleanupPending.
            ensureCleanupPendingBestEffort()
            return NativeCallbackStatus.COMMIT_UNCERTAIN
        } finally {
            if (acquiredGuard) {
                inCallback.set(false)
            }
            // Unconditionally zeroize transient input buffers on EVERY exit path after use.
            dsid.fill(0)
            cookieHeader.fill(0)
            clientId.fill(0)
        }
    }

    override fun load(): ByteArray {
        if (inCallback.get() == true) {
            return byteArrayOf(NativeCallbackStatus.LOAD_TAG_READ_FAILED)
        }
        inCallback.set(true)
        try {
            return when (sessionBridge.loadNoRestore()) {
                is SessionStoreResult.Success -> byteArrayOf(NativeCallbackStatus.LOAD_TAG_NONE)
                is SessionStoreResult.Failure -> byteArrayOf(NativeCallbackStatus.LOAD_TAG_READ_FAILED)
            }
        } catch (_: Throwable) {
            return byteArrayOf(NativeCallbackStatus.LOAD_TAG_READ_FAILED)
        } finally {
            inCallback.set(false)
        }
    }

    override fun markCleanupPending(): Int {
        if (inCallback.get() == true) {
            return NativeCallbackStatus.CLEANUP_FAILED
        }
        inCallback.set(true)
        try {
            return when (coordinator.markCleanupPendingFromNativeBoundary()) {
                is IntegrationResult.Success -> NativeCallbackStatus.OK
                is IntegrationResult.Failure -> NativeCallbackStatus.CLEANUP_FAILED
            }
        } catch (_: Throwable) {
            ensureCleanupPendingBestEffort()
            return NativeCallbackStatus.CLEANUP_FAILED
        } finally {
            inCallback.set(false)
        }
    }

    override fun completeCleanup(): Int {
        if (inCallback.get() == true) {
            return NativeCallbackStatus.CLEANUP_FAILED
        }
        inCallback.set(true)
        try {
            return when (coordinator.retryCleanup(expectedEpoch = null)) {
                is IntegrationResult.Success -> NativeCallbackStatus.OK
                is IntegrationResult.Failure -> NativeCallbackStatus.CLEANUP_FAILED
            }
        } catch (_: Throwable) {
            ensureCleanupPendingBestEffort()
            return NativeCallbackStatus.CLEANUP_FAILED
        } finally {
            inCallback.set(false)
        }
    }

    override fun isCleanupPending(): Int {
        if (inCallback.get() == true) {
            return NativeCallbackStatus.CLEANUP_STATUS_READ_FAILED
        }
        inCallback.set(true)
        try {
            val snap = coordinator.currentSnapshot()
            if (snap.state == LifecycleGateState.CLEANUP_PENDING ||
                snap.state == LifecycleGateState.CLOSED_COLD_START
            ) {
                return NativeCallbackStatus.CLEANUP_IS_PENDING
            }
            return when (val pending = sessionBridge.isCleanupPending()) {
                is SessionStoreResult.Success ->
                    if (pending.value) {
                        NativeCallbackStatus.CLEANUP_IS_PENDING
                    } else {
                        NativeCallbackStatus.CLEANUP_NOT_PENDING
                    }
                is SessionStoreResult.Failure -> NativeCallbackStatus.CLEANUP_STATUS_READ_FAILED
            }
        } catch (_: Throwable) {
            return NativeCallbackStatus.CLEANUP_STATUS_READ_FAILED
        } finally {
            inCallback.set(false)
        }
    }

    private fun ensureCleanupPendingBestEffort() {
        try {
            coordinator.markUncertainFromNativeBoundary()
        } catch (_: Throwable) {
            // Best-effort quarantine; caller still receives fail-closed status code.
        }
    }

    private fun validateRegionCode(regionCode: Int): Byte? = when (regionCode) {
        SessionRegion.GLOBAL.wireCode.toInt() -> SessionRegion.GLOBAL.wireCode
        SessionRegion.MAINLAND_CHINA.wireCode.toInt() -> SessionRegion.MAINLAND_CHINA.wireCode
        else -> null
    }

    private fun decodeValidatedAsciiClientId(bytes: ByteArray): String? {
        if (bytes.isEmpty() || bytes.size > StoredSessionRecord.MAX_CLIENT_ID_LENGTH) {
            return null
        }
        val chars = CharArray(bytes.size)
        return try {
            for (i in bytes.indices) {
                val v = bytes[i].toInt() and 0xFF
                val ok = (v in '0'.code..'9'.code) ||
                    (v in 'A'.code..'Z'.code) ||
                    (v in 'a'.code..'z'.code) ||
                    v == '-'.code ||
                    v == '_'.code
                if (!ok) return null
                chars[i] = v.toChar()
            }
            String(chars)
        } finally {
            chars.fill('\u0000')
        }
    }
}
