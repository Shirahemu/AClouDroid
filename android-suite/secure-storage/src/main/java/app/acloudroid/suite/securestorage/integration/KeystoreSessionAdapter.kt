package app.acloudroid.suite.securestorage.integration

import android.content.Context
import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.CanonicalScopeRegistry
import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.SessionStoreError
import app.acloudroid.suite.securestorage.SessionStoreResult
import app.acloudroid.suite.securestorage.StoredSessionRecord
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Process-wide single-owner registry ensuring only one active owner exists per canonical
 * storage scope within the app process.
 */
internal object SingleOwnerScopeRegistry {
    private val owners = ConcurrentHashMap<String, Any>()

    fun canonicalScopeKey(rootDir: File, scope: String): String =
        "${CanonicalScopeRegistry.canonicalKey(rootDir)}|$scope"

    fun tryAcquire(key: String, owner: Any): Boolean =
        owners.putIfAbsent(key, owner) == null

    fun release(key: String, owner: Any) {
        owners.remove(key, owner)
    }

    internal fun isOwned(key: String): Boolean = owners.containsKey(key)
}

/**
 * Narrow Android Keystore session-store adapter implementing [KeystoreSessionBridge].
 *
 * Contract guarantees:
 * - **Single owner**: production construction via [create] binds to the canonical process-wide
 *   [AndroidKeystoreSessionStore] instance over `context.noBackupFilesDir`.
 * - **No restore**: [loadNoRestore] never restores a persisted session from disk and never
 *   triggers Keystore decrypt or key creation; it only probes pending/corruption state fail-closed.
 * - **Zeroized secret handoff**: temporary [StoredSessionRecord] buffers are always closed in
 *   `finally` blocks before returning from [saveAtomic].
 * - **Fail-closed exception boundary**: no raw runtime or JCA/IO exceptions escape across the
 *   adapter boundary.
 */
class KeystoreSessionAdapter internal constructor(
    private val store: AndroidKeystoreSessionStore,
) : KeystoreSessionBridge {

    override fun saveAtomic(
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        generation: Long,
        cookieHeaderUtf8: ByteArray,
        clientId: String,
    ): SessionStoreResult<Unit> {
        val region = SessionRegion.fromWireCode(regionWireCode)
            ?: return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
        if (generation < 0L) {
            return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
        }
        val record = try {
            StoredSessionRecord.create(
                region = region,
                dsidUtf8 = dsidUtf8,
                generation = generation,
                cookieHeaderUtf8 = cookieHeaderUtf8,
                clientId = clientId,
            )
        } catch (_: IllegalArgumentException) {
            return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
        } catch (_: Exception) {
            return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
        }

        return try {
            record.use { validated ->
                store.saveAtomic(validated)
            }
        } catch (_: Throwable) {
            // Any Throwable after entering store.saveAtomic cannot prove no-commit -> CommitUncertain.
            SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN)
        }
    }

    override fun loadNoRestore(): SessionStoreResult<Nothing?> {
        return try {
            when (val pending = store.isCleanupPending()) {
                is SessionStoreResult.Success -> SessionStoreResult.Success(null)
                is SessionStoreResult.Failure -> SessionStoreResult.Failure(pending.error)
            }
        } catch (_: Exception) {
            SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
        }
    }

    override fun markCleanupPending(): SessionStoreResult<Unit> =
        try {
            store.markCleanupPending()
        } catch (_: Throwable) {
            SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED)
        }

    override fun completeCleanup(): SessionStoreResult<Unit> =
        try {
            store.completeCleanup()
        } catch (_: Throwable) {
            SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED)
        }

    override fun completeCleanupIfEpoch(expectedStoreEpoch: Long): SessionStoreResult<Boolean> =
        try {
            store.completeCleanupIfEpoch(expectedStoreEpoch)
        } catch (_: Throwable) {
            SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED)
        }

    override fun isCleanupPending(): SessionStoreResult<Boolean> =
        try {
            store.isCleanupPending()
        } catch (_: Throwable) {
            SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
        }

    override fun currentStoreEpoch(): Long = store.currentEpoch()

    companion object {
        /**
         * Returns an adapter backed by the canonical single-owner [AndroidKeystoreSessionStore]
         * rooted in `context.applicationContext.noBackupFilesDir`.
         */
        fun create(
            context: Context,
            storeScope: String = AndroidKeystoreSessionStore.DEFAULT_SCOPE,
        ): KeystoreSessionAdapter = KeystoreSessionAdapter(
            store = AndroidKeystoreSessionStore.create(context, storeScope),
        )
    }
}
