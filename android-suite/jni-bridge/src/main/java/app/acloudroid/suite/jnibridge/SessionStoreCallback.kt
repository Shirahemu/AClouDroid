package app.acloudroid.suite.jnibridge

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/**
 * Thread-local reentrancy flag shared between [SessionStoreCallbackAdapter] and [JniBridgeClient].
 * Any bridge call attempted on the same thread from inside a `SessionStore` callback fails closed
 * with [BridgeErrorCode.REENTRANCY_DENIED] before crossing JNI.
 */
internal object CallbackReentrancyState {
    private val inCallback = ThreadLocal.withInitial { false }

    fun isInCallback(): Boolean = inCallback.get() == true

    inline fun <R> runInsideCallback(block: () -> R): R {
        val prev = inCallback.get() == true
        inCallback.set(true)
        return try {
            block()
        } finally {
            inCallback.set(prev)
        }
    }
}

/**
 * Low-level JNI callback interface invoked exclusively by Rust's dedicated blocking
 * `StoreWorker` thread (`"icloud-jni-store"`).
 *
 * Kept intact by `consumer-rules.pro`. Never called on Tokio reactor threads or the Android UI thread.
 */
interface SessionStoreNativeCallback {
    /**
     * Attempt-bound initial sign-in commit (Stage 2 / Review #9).
     * JNI descriptor: `(JIJ[B[B[B)I`
     * Requires `attemptId > 0`, `generation >= 1`.
     * Returns: `0 = OK`, `2 = WRITE_FAILED`, `3 = COMMIT_UNCERTAIN`, `4 = CLEANUP_FAILED`.
     */
    fun saveAtomicForAttempt(
        attemptId: Long,
        regionCode: Int,
        generation: Long,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
    ): Int

    /**
     * Active-session cookie/token rotation refresh (separate from initial attempt commit).
     * JNI descriptor: `(JI[B[B[B)I`
     * Requires `expectedGeneration >= 1` and active session at `expectedGeneration`.
     * Returns: `0 = OK`, `2 = WRITE_FAILED`, `3 = COMMIT_UNCERTAIN`, `4 = CLEANUP_FAILED`.
     */
    fun saveActiveRefresh(
        expectedGeneration: Long,
        regionCode: Int,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
    ): Int

    /**
     * Legacy un-scoped initial save: ALWAYS fails closed (`WRITE_FAILED`) in production
     * (Review #9 `issuecomment-8155215832` — zero production bypass).
     * JNI descriptor: `(IJ[B[B[B)I`
     */
    fun saveAtomic(
        regionCode: Int,
        generation: Long,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
    ): Int

    /**
     * JNI descriptor: `()[B`
     * First-APK no-restore policy: `[0x00]` = empty, `[0x02]` = READ_FAILED.
     */
    fun load(): ByteArray

    /** JNI descriptor: `()I` (`0 = OK`, `4 = CLEANUP_FAILED`). */
    fun markCleanupPending(): Int

    /** JNI descriptor: `()I` (`0 = OK`, `4 = CLEANUP_FAILED`). */
    fun completeCleanup(): Int

    /** JNI descriptor: `()I` (`0 = FALSE`, `1 = TRUE`, `2 = READ_FAILED`). */
    fun isCleanupPending(): Int
}

enum class BridgeStoreError(val nativeStatusCode: Int) {
    READ_FAILED(1),
    WRITE_FAILED(2),
    COMMIT_UNCERTAIN(3),
    CLEANUP_FAILED(4),
}

sealed interface BridgeStoreResult<out T> {
    data class Success<T>(val value: T) : BridgeStoreResult<T>
    data class Failure(val error: BridgeStoreError) : BridgeStoreResult<Nothing>
}

/**
 * Secret-minimized session record passed between [SessionStoreCallbackAdapter] and a
 * platform store implementation (such as `:secure-storage`'s `AndroidKeystoreSessionStore`).
 */
class BridgeStoredSessionRecord(
    val region: BridgeRegion,
    val dsid: ZeroizableBytes,
    val generation: Long,
    val cookieHeader: ZeroizableBytes,
    val clientId: String,
) : AutoCloseable {
    override fun close() {
        dsid.close()
        cookieHeader.close()
    }

    override fun toString(): String =
        "BridgeStoredSessionRecord(region=$region, generation=$generation, dsid=[REDACTED], cookieHeader=[REDACTED], clientId=[REDACTED])"
}

/**
 * Typed Kotlin storage interface aligned with the Stage 2 / Review #9 attempt-bound store ABI:
 * - [saveAtomicForAttempt] binds initial session persistence to an explicit `attemptId > 0`.
 * - [saveActiveRefresh] rotates cookies/tokens strictly on an already-active `expectedGeneration`.
 * - Legacy un-scoped initial save in `READY` is forbidden (no production bypass).
 */
interface BridgeSessionStore {
    fun saveAtomicForAttempt(
        attemptId: Long,
        record: BridgeStoredSessionRecord,
    ): BridgeStoreResult<Unit>

    fun saveActiveRefresh(
        expectedGeneration: Long,
        record: BridgeStoredSessionRecord,
    ): BridgeStoreResult<Unit>

    fun load(): BridgeStoreResult<BridgeStoredSessionRecord?>
    fun markCleanupPending(): BridgeStoreResult<Unit>
    fun completeCleanup(): BridgeStoreResult<Unit>
    fun isCleanupPending(): BridgeStoreResult<Boolean>
}

/**
 * Fail-closed adapter bridging [SessionStoreNativeCallback] (JNI) to [BridgeSessionStore].
 *
 * Guarantees:
 * - Enforces attempt-bound [saveAtomicForAttempt] and separate [saveActiveRefresh]; legacy
 *   [saveAtomic] ALWAYS fails closed with `WRITE_FAILED` (no production bypass).
 * - Wraps every callback in [CallbackReentrancyState.runInsideCallback].
 * - Catches all [Throwable] fail-closed without logging or propagating exception text.
 * - Zeroizes `dsidUtf8`, `cookieHeaderUtf8`, and `clientIdUtf8` in outermost `finally` blocks
 *   on ALL exit paths (success, invalid input, reentry, legacy reject, exception).
 */
class SessionStoreCallbackAdapter(
    private val store: BridgeSessionStore,
    private val allowRestoreRecordFrame: Boolean = false,
) : SessionStoreNativeCallback {
    override fun saveAtomicForAttempt(
        attemptId: Long,
        regionCode: Int,
        generation: Long,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
    ): Int = executeSaveCallback(
        regionCode = regionCode,
        generation = generation,
        dsidUtf8 = dsidUtf8,
        cookieHeaderUtf8 = cookieHeaderUtf8,
        clientIdUtf8 = clientIdUtf8,
        extraValid = attemptId > 0L && generation >= 1L,
    ) { record ->
        store.saveAtomicForAttempt(attemptId, record)
    }

    override fun saveActiveRefresh(
        expectedGeneration: Long,
        regionCode: Int,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
    ): Int = executeSaveCallback(
        regionCode = regionCode,
        generation = expectedGeneration,
        dsidUtf8 = dsidUtf8,
        cookieHeaderUtf8 = cookieHeaderUtf8,
        clientIdUtf8 = clientIdUtf8,
        extraValid = expectedGeneration >= 1L,
    ) { record ->
        store.saveActiveRefresh(expectedGeneration, record)
    }

    override fun saveAtomic(
        regionCode: Int,
        generation: Long,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
    ): Int = try {
        // Legacy un-scoped initial save in READY fails closed (zero production bypass).
        BridgeStoreError.WRITE_FAILED.nativeStatusCode
    } finally {
        dsidUtf8.fill(0)
        cookieHeaderUtf8.fill(0)
        clientIdUtf8.fill(0)
    }

    private fun executeSaveCallback(
        regionCode: Int,
        generation: Long,
        dsidUtf8: ByteArray,
        cookieHeaderUtf8: ByteArray,
        clientIdUtf8: ByteArray,
        extraValid: Boolean,
        invokeStore: (BridgeStoredSessionRecord) -> BridgeStoreResult<Unit>,
    ): Int = try {
        CallbackReentrancyState.runInsideCallback {
            try {
                if (!extraValid) {
                    return@runInsideCallback BridgeStoreError.WRITE_FAILED.nativeStatusCode
                }
                val region = BridgeRegion.fromWireCode(regionCode)
                    ?: return@runInsideCallback BridgeStoreError.WRITE_FAILED.nativeStatusCode
                if (generation < 0L ||
                    !isValidSessionIdentifierBytes(dsidUtf8, BridgeConstants.MAX_DSID_BYTES) ||
                    cookieHeaderUtf8.isEmpty() ||
                    cookieHeaderUtf8.size > BridgeConstants.MAX_SECRET_BYTES ||
                    !isValidSessionClientIdBytes(clientIdUtf8)
                ) {
                    return@runInsideCallback BridgeStoreError.WRITE_FAILED.nativeStatusCode
                }
                val clientId = decodeStrictUtf8(clientIdUtf8)
                    ?: return@runInsideCallback BridgeStoreError.WRITE_FAILED.nativeStatusCode
                val record = BridgeStoredSessionRecord(
                    region = region,
                    dsid = ZeroizableBytes.copyOf(dsidUtf8),
                    generation = generation,
                    cookieHeader = ZeroizableBytes.copyOf(cookieHeaderUtf8),
                    clientId = clientId,
                )
                record.use { rec ->
                    when (val res = invokeStore(rec)) {
                        is BridgeStoreResult.Success -> STATUS_OK
                        is BridgeStoreResult.Failure -> res.error.nativeStatusCode
                    }
                }
            } catch (_: Throwable) {
                // Unhandled throwable during save leaves durability uncertain -> fail closed.
                BridgeStoreError.COMMIT_UNCERTAIN.nativeStatusCode
            }
        }
    } finally {
        dsidUtf8.fill(0)
        cookieHeaderUtf8.fill(0)
        clientIdUtf8.fill(0)
    }

    override fun load(): ByteArray = CallbackReentrancyState.runInsideCallback {
        try {
            when (val res = store.load()) {
                is BridgeStoreResult.Failure -> byteArrayOf(LOAD_TAG_ERROR)
                is BridgeStoreResult.Success -> {
                    val rec = res.value ?: return@runInsideCallback byteArrayOf(LOAD_TAG_EMPTY)
                    rec.use {
                        // First-APK no-restore policy: a persisted record fails closed with READ_FAILED
                        // unless the non-production future-restore codec is explicitly enabled.
                        if (!allowRestoreRecordFrame) {
                            byteArrayOf(LOAD_TAG_ERROR)
                        } else {
                            encodeRecordFrame(it)
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            byteArrayOf(LOAD_TAG_ERROR)
        }
    }

    override fun markCleanupPending(): Int = CallbackReentrancyState.runInsideCallback {
        try {
            when (store.markCleanupPending()) {
                is BridgeStoreResult.Success -> STATUS_OK
                is BridgeStoreResult.Failure -> BridgeStoreError.CLEANUP_FAILED.nativeStatusCode
            }
        } catch (_: Throwable) {
            BridgeStoreError.CLEANUP_FAILED.nativeStatusCode
        }
    }

    override fun completeCleanup(): Int = CallbackReentrancyState.runInsideCallback {
        try {
            when (store.completeCleanup()) {
                is BridgeStoreResult.Success -> STATUS_OK
                is BridgeStoreResult.Failure -> BridgeStoreError.CLEANUP_FAILED.nativeStatusCode
            }
        } catch (_: Throwable) {
            BridgeStoreError.CLEANUP_FAILED.nativeStatusCode
        }
    }

    override fun isCleanupPending(): Int = CallbackReentrancyState.runInsideCallback {
        try {
            when (val res = store.isCleanupPending()) {
                is BridgeStoreResult.Success -> if (res.value) 1 else 0
                is BridgeStoreResult.Failure -> 2
            }
        } catch (_: Throwable) {
            2
        }
    }

    private fun encodeRecordFrame(record: BridgeStoredSessionRecord): ByteArray {
        if (record.generation < 0L || !isValidSessionClientId(record.clientId)) {
            return byteArrayOf(LOAD_TAG_ERROR)
        }
        val cidBytes = record.clientId.toByteArray(StandardCharsets.UTF_8)
        return record.dsid.useCopy { dsidBytes ->
            record.cookieHeader.useCopy { cookieBytes ->
                if (!isValidSessionIdentifierBytes(dsidBytes, BridgeConstants.MAX_DSID_BYTES) ||
                    cookieBytes.isEmpty() || cookieBytes.size > BridgeConstants.MAX_SECRET_BYTES
                ) {
                    return@useCopy byteArrayOf(LOAD_TAG_ERROR)
                }
                val totalLen = 1 + 1 + 8 + 2 + dsidBytes.size + 2 + cidBytes.size + 4 + cookieBytes.size
                val out = ByteArray(totalLen)
                val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)
                buf.put(LOAD_TAG_RECORD)
                buf.put(record.region.wireCode.toByte())
                buf.putLong(record.generation)
                buf.putShort(dsidBytes.size.toShort())
                buf.put(dsidBytes)
                buf.putShort(cidBytes.size.toShort())
                buf.put(cidBytes)
                buf.putInt(cookieBytes.size)
                buf.put(cookieBytes)
                out
            }
        }
    }

    private fun decodeStrictUtf8(bytes: ByteArray): String? = try {
        StandardCharsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (_: Throwable) {
        null
    }

    companion object {
        private const val STATUS_OK: Int = 0
        const val LOAD_TAG_EMPTY: Byte = 0x00
        const val LOAD_TAG_RECORD: Byte = 0x01
        const val LOAD_TAG_ERROR: Byte = 0x02

        /**
         * Validates Session/JNI/Keystore `clientId`: strictly 1..=64 ASCII `[A-Za-z0-9_-]`
         * with zero trimming, normalization, or case transformation.
         */
        fun isValidSessionClientId(value: String): Boolean {
            if (value.isEmpty() || value.length > BridgeConstants.MAX_CLIENT_ID_BYTES) return false
            for (ch in value) {
                val c = ch.code
                if (c > 0x7F || !isAsciiIdentifierByte(c)) return false
            }
            return true
        }

        fun isValidSessionClientIdBytes(bytes: ByteArray): Boolean =
            isValidSessionIdentifierBytes(bytes, BridgeConstants.MAX_CLIENT_ID_BYTES)

        fun isValidSessionIdentifierBytes(bytes: ByteArray, maxLen: Int): Boolean {
            if (bytes.isEmpty() || bytes.size > maxLen) return false
            for (b in bytes) {
                if (!isAsciiIdentifierByte(b.toInt() and 0xFF)) return false
            }
            return true
        }

        private fun isAsciiIdentifierByte(v: Int): Boolean =
            (v in '0'.code..'9'.code) ||
                (v in 'A'.code..'Z'.code) ||
                (v in 'a'.code..'z'.code) ||
                v == '-'.code ||
                v == '_'.code
    }
}
