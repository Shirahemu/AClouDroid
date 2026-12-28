package app.acloudroid.suite.securestorage

import java.security.MessageDigest

/**
 * Explicit Apple account routing region matching Rust `icloud_types::Region`.
 *
 * Neither device locale nor IP address selects this value; callers must pass it explicitly.
 */
enum class SessionRegion(internal val wireCode: Byte) {
    GLOBAL(0x01),
    MAINLAND_CHINA(0x02);

    internal companion object {
        fun fromWireCode(code: Byte): SessionRegion? = when (code) {
            GLOBAL.wireCode -> GLOBAL
            MAINLAND_CHINA.wireCode -> MAINLAND_CHINA
            else -> null
        }
    }
}

/**
 * Structured, non-sensitive storage failure kind matching Rust `SessionStoreError`.
 *
 * Never includes secret payloads, key aliases, crypto stack traces, or filesystem paths.
 */
enum class SessionStoreError(
    val code: String,
    val safeMessage: String,
) {
    READ_FAILED("READ_FAILED", "Failed to read persisted session state"),
    WRITE_FAILED("WRITE_FAILED", "Failed to persist session state atomically"),
    COMMIT_UNCERTAIN(
        "COMMIT_UNCERTAIN",
        "Session state persistence outcome is uncertain; cleanup is required",
    ),
    CLEANUP_FAILED("CLEANUP_FAILED", "Failed to complete session cleanup"),
}

/**
 * Explicit fail-closed outcome type mirroring Rust `Result<T, SessionStoreError>`.
 */
sealed class SessionStoreResult<out T> {
    data class Success<T>(val value: T) : SessionStoreResult<T>()

    data class Failure(val error: SessionStoreError) : SessionStoreResult<Nothing>()

    val isSuccess: Boolean
        get() = this is Success

    val isFailure: Boolean
        get() = this is Failure

    fun getOrNull(): T? = when (this) {
        is Success -> value
        is Failure -> null
    }

    fun errorOrNull(): SessionStoreError? = when (this) {
        is Success -> null
        is Failure -> error
    }
}

/**
 * Redacted, mutable byte container for transient secrets (such as cookie headers and DSIDs).
 *
 * Calling [close] overwrites the internal buffer with zeros on a best-effort basis to shrink
 * in-memory exposure. On JVM/ART managed runtimes, compacting garbage collectors may still
 * retain prior copies until memory is reclaimed; see module README for managed-memory limits.
 */
class SecretBytes private constructor(
    private var buffer: ByteArray?,
) : AutoCloseable {
    /**
     * Executes [block] with a short-lived defensive copy of the secret bytes and wipes that
     * temporary copy in a `finally` block before returning.
     *
     * @throws IllegalStateException if this [SecretBytes] instance has already been closed.
     */
    @Synchronized
    fun <R> useBytes(block: (ByteArray) -> R): R {
        val current = buffer ?: throw IllegalStateException("SecretBytes has been closed")
        val copy = current.copyOf()
        return try {
            block(copy)
        } finally {
            copy.fill(0)
        }
    }

    /**
     * Returns a newly allocated copy of the secret bytes. The caller is responsible for
     * zeroing the returned array as soon as it is no longer needed.
     */
    @Synchronized
    fun copyBytes(): ByteArray {
        val current = buffer ?: throw IllegalStateException("SecretBytes has been closed")
        return current.copyOf()
    }

    @Synchronized
    fun size(): Int {
        val current = buffer ?: throw IllegalStateException("SecretBytes has been closed")
        return current.size
    }

    @Synchronized
    fun isClosed(): Boolean = buffer == null

    @Synchronized
    fun contentEqualsConstantTime(other: ByteArray): Boolean {
        val current = buffer ?: return false
        return MessageDigest.isEqual(current, other)
    }

    @Synchronized
    fun contentEqualsConstantTime(other: SecretBytes): Boolean {
        val current = buffer ?: return false
        return other.useBytesIfOpen { otherBytes ->
            MessageDigest.isEqual(current, otherBytes)
        } ?: false
    }

    @Synchronized
    private fun <R> useBytesIfOpen(block: (ByteArray) -> R): R? {
        val current = buffer ?: return null
        return block(current)
    }

    @Synchronized
    override fun close() {
        buffer?.fill(0)
        buffer = null
    }

    override fun toString(): String = "SecretBytes([REDACTED])"

    companion object {
        fun copyOf(source: ByteArray): SecretBytes = SecretBytes(source.copyOf())

        internal fun wrapOwned(owned: ByteArray): SecretBytes = SecretBytes(owned)
    }
}

/**
 * Validated session record matching Rust `icloud_session::StoredSessionRecord`.
 *
 * Holds secret fields in [SecretBytes] rather than immutable [String] instances so callers
 * can wipe transient heap buffers via [close] / `use { ... }`. All sensitive fields are
 * redacted in [toString].
 */
class StoredSessionRecord private constructor(
    val region: SessionRegion,
    val dsid: SecretBytes,
    val generation: Long,
    val cookieHeader: SecretBytes,
    val clientId: String,
) : AutoCloseable {
    fun isClosed(): Boolean = dsid.isClosed() || cookieHeader.isClosed()

    override fun close() {
        dsid.close()
        cookieHeader.close()
    }

    override fun toString(): String =
        "StoredSessionRecord(region=$region, dsid=[REDACTED], generation=$generation, " +
            "hasCookies=${!cookieHeader.isClosed()}, clientId=[REDACTED])"

    companion object {
        const val MAX_DSID_BYTES: Int = 64
        const val MAX_CLIENT_ID_LENGTH: Int = 64
        const val MAX_COOKIE_HEADER_BYTES: Int = 16 * 1024

        /**
         * Validates and constructs a [StoredSessionRecord], defensively copying [dsidUtf8]
         * and [cookieHeaderUtf8].
         *
         * @throws IllegalArgumentException with a non-secret message if any field fails validation.
         */
        fun create(
            region: SessionRegion,
            dsidUtf8: ByteArray,
            generation: Long,
            cookieHeaderUtf8: ByteArray,
            clientId: String,
        ): StoredSessionRecord {
            require(generation >= 0L) { "Session generation must be non-negative" }
            require(isValidIdentifierBytes(dsidUtf8, MAX_DSID_BYTES)) {
                "Invalid DSID format or length"
            }
            require(isValidIdentifierString(clientId, MAX_CLIENT_ID_LENGTH)) {
                "Invalid clientId format or length"
            }
            require(isValidCookieHeaderBytes(cookieHeaderUtf8)) {
                "Invalid cookieHeader format or length"
            }
            return StoredSessionRecord(
                region = region,
                dsid = SecretBytes.copyOf(dsidUtf8),
                generation = generation,
                cookieHeader = SecretBytes.copyOf(cookieHeaderUtf8),
                clientId = clientId,
            )
        }

        internal fun createFromOwnedValidated(
            region: SessionRegion,
            dsidOwned: ByteArray,
            generation: Long,
            cookieHeaderOwned: ByteArray,
            clientId: String,
        ): StoredSessionRecord? {
            if (generation < 0L ||
                !isValidIdentifierBytes(dsidOwned, MAX_DSID_BYTES) ||
                !isValidIdentifierString(clientId, MAX_CLIENT_ID_LENGTH) ||
                !isValidCookieHeaderBytes(cookieHeaderOwned)
            ) {
                dsidOwned.fill(0)
                cookieHeaderOwned.fill(0)
                return null
            }
            return StoredSessionRecord(
                region = region,
                dsid = SecretBytes.wrapOwned(dsidOwned),
                generation = generation,
                cookieHeader = SecretBytes.wrapOwned(cookieHeaderOwned),
                clientId = clientId,
            )
        }

        internal fun isValidIdentifierBytes(bytes: ByteArray, maxLen: Int): Boolean {
            if (bytes.isEmpty() || bytes.size > maxLen) return false
            for (b in bytes) {
                if (!isAsciiIdentifierByte(b.toInt() and 0xFF)) return false
            }
            return true
        }

        internal fun isValidIdentifierString(value: String, maxLen: Int): Boolean {
            if (value.isEmpty() || value.length > maxLen) return false
            for (ch in value) {
                val code = ch.code
                if (code > 0x7F || !isAsciiIdentifierByte(code)) return false
            }
            return true
        }

        internal fun isValidCookieHeaderBytes(bytes: ByteArray): Boolean {
            if (bytes.isEmpty() || bytes.size > MAX_COOKIE_HEADER_BYTES) return false
            for (b in bytes) {
                val v = b.toInt() and 0xFF
                // Allow printable ASCII (0x20..0x7E) and horizontal tab (0x09); reject CR/LF/NUL/CTLs.
                if (v != 0x09 && (v < 0x20 || v > 0x7E)) return false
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

/**
 * Durable, atomic encrypted session storage contract compatible with Rust `SessionStore`.
 *
 * Guarantees:
 * 1. [saveAtomic] commits all-or-nothing; any failure leaves previously committed state intact.
 * 2. [markCleanupPending] persists a durable cleanup marker before local wipe, blocking
 *    restoration and new saves until [completeCleanup] succeeds.
 * 3. Only authenticated ciphertext is ever persisted; plaintext is never written to storage.
 */
interface SessionStore {
    fun saveAtomic(record: StoredSessionRecord): SessionStoreResult<Unit>

    fun load(): SessionStoreResult<StoredSessionRecord?>

    fun markCleanupPending(): SessionStoreResult<Unit>

    fun completeCleanup(): SessionStoreResult<Unit>

    fun isCleanupPending(): SessionStoreResult<Boolean>
}
