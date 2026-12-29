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
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock

/**
 * Shared canonical authority state for a storage scope across successive owner incarnations.
 *
 * Every owner incarnation over the same canonical scope shares one [scopeLock] and one
 * [activeIncarnationId] slot, so revoking an old owner's authority before releasing ownership
 * immediately blocks all late reads, writes, aborts, and unscoped cleanups from that old owner.
 */
internal class CanonicalScopeAuthority {
    val scopeLock: ReentrantLock = ReentrantLock()
    @Volatile var activeIncarnationId: Long = 0L
}

/**
 * Per-owner authority lease tied to a non-reusable [OwnerIncarnation].
 */
internal class ScopeAuthorityLease(
    val scopeKey: String,
    val authority: CanonicalScopeAuthority,
    val incarnation: OwnerIncarnation,
    val ownerToken: Any,
) {
    @Volatile var revoked: Boolean = false

    fun isAuthoritative(): Boolean =
        !revoked && authority.activeIncarnationId == incarnation.value

    fun revokeLocked() {
        revoked = true
        if (authority.activeIncarnationId == incarnation.value) {
            authority.activeIncarnationId = 0L
        }
    }
}

/**
 * Strictly monotonic, overflow-safe [SignInAttemptId] generator (`1..Long.MAX_VALUE`).
 *
 * Intentionally exposes NO reset, decrement, or setter API so issued IDs can never be repeated.
 * Returns `null` fail-closed at `Long.MAX_VALUE` instead of wrapping around.
 */
internal class MonotonicSignInAttemptIdGenerator(
    initialValue: Long = 0L,
) {
    init {
        require(initialValue >= 0L) { "Initial attempt counter must be non-negative" }
    }

    private val counter = AtomicLong(initialValue)

    fun nextOrNull(): SignInAttemptId? {
        while (true) {
            val current = counter.get()
            if (current == Long.MAX_VALUE) {
                return null
            }
            val next = current + 1L
            if (counter.compareAndSet(current, next)) {
                return SignInAttemptId(next)
            }
        }
    }
}

/**
 * Process-wide single-owner registry ensuring only one active owner incarnation exists per
 * canonical storage scope within the app process, with a shared [CanonicalScopeAuthority]
 * lock boundary across incarnations.
 */
internal object SingleOwnerScopeRegistry {
    private val incarnationCounter = AtomicLong(1L)
    private val epochCounter = AtomicLong(1L)
    private val signInAttemptGenerator = MonotonicSignInAttemptIdGenerator(0L)
    private val authorities = ConcurrentHashMap<String, CanonicalScopeAuthority>()
    private val owners = ConcurrentHashMap<String, Any>()

    fun nextIncarnation(): OwnerIncarnation = OwnerIncarnation(incarnationCounter.getAndIncrement())

    fun nextInitialEpoch(): LifecycleEpoch = LifecycleEpoch(epochCounter.getAndIncrement() * 1000L)

    fun signInAttemptIdGenerator(): MonotonicSignInAttemptIdGenerator = signInAttemptGenerator

    fun canonicalScopeKey(rootDir: File, scope: String): String =
        "${CanonicalScopeRegistry.canonicalKey(rootDir)}|$scope"

    fun authorityFor(scopeKey: String): CanonicalScopeAuthority =
        authorities.computeIfAbsent(scopeKey) { CanonicalScopeAuthority() }

    fun tryAcquire(
        key: String,
        incarnation: OwnerIncarnation,
    ): ScopeAuthorityLease? {
        val authority = authorityFor(key)
        authority.scopeLock.lock()
        try {
            val token = Any()
            if (owners.putIfAbsent(key, token) != null) {
                return null
            }
            authority.activeIncarnationId = incarnation.value
            return ScopeAuthorityLease(key, authority, incarnation, token)
        } finally {
            authority.scopeLock.unlock()
        }
    }

    /**
     * Revokes authority BEFORE releasing the scope slot so no late operation from the closing
     * owner can observe authority while or after a new owner claims the scope.
     */
    fun revokeAuthority(lease: ScopeAuthorityLease) {
        lease.authority.scopeLock.lock()
        try {
            lease.revokeLocked()
        } finally {
            lease.authority.scopeLock.unlock()
        }
    }

    fun releaseOwnerSlot(lease: ScopeAuthorityLease) {
        lease.authority.scopeLock.lock()
        try {
            lease.revokeLocked()
            owners.remove(lease.scopeKey, lease.ownerToken)
        } finally {
            lease.authority.scopeLock.unlock()
        }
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
