package app.acloudroid.suite.securestorage.integration

import android.content.Context
import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.DirPresence
import app.acloudroid.suite.securestorage.FilePresence
import app.acloudroid.suite.securestorage.FileStorageOps
import app.acloudroid.suite.securestorage.PosixFileStorageOps
import app.acloudroid.suite.securestorage.SessionStoreError
import app.acloudroid.suite.securestorage.SessionStoreResult
import java.io.File
import java.io.IOException
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock

/**
 * Single-owner, serialized cold-start & session lifecycle coordinator.
 *
 * Enforces the integration contract:
 * 1. **Single owner / single process**: enforces exclusive ownership per canonical scope in-process
 *    and acquires a stable parent-anchored POSIX `FileLock` in `noBackupFilesDir` for same-UID
 *    cross-process serialization.
 * 2. **Gate closed on cold start & no restore**: starts in [LifecycleGateState.CLOSED_COLD_START]
 *    and opens ([LifecycleGateState.READY_FOR_SIGN_IN]) ONLY after confirmed durable deletion of
 *    session ciphertext, Keystore key, and ALL registered [PrivateCacheNamespaceCleaner]s.
 * 3. **Strict serialization**: startup cleanup, logout, retry cleanup, and sign-in commit all
 *    serialize under one lock.
 * 4. **CleanupPending on uncertainty**: any uncertain session commit (`COMMIT_UNCERTAIN`),
 *    cleanup failure, or unreadable/corrupt marker enters fail-closed [LifecycleGateState.CLEANUP_PENDING]
 *    with a durable on-disk coordinator marker.
 * 5. **Stale cleanup prohibition**: epoch-scoped `logout(expectedEpoch)` and `retryCleanup(expectedEpoch)`
 *    reject stale epochs as pure no-ops, and `retryCleanup()` never wipes an `ACTIVE_SESSION`.
 */
class ColdStartSessionCoordinator internal constructor(
    private val sessionBridge: KeystoreSessionBridge,
    private val cacheCleaners: List<PrivateCacheNamespaceCleaner>,
    private val stateDir: File,
    private val lockFile: File,
    private val fileOps: FileStorageOps,
    private val ownerKey: String,
) : EpochLivenessOracle, AutoCloseable {

    private val lifecycleLock = ReentrantLock()
    private val coordinatorMarkerFile = File(stateDir, COORDINATOR_CLEANUP_MARKER_NAME)

    @Volatile
    private var snapshot: LifecycleGateSnapshot = LifecycleGateSnapshot(
        state = LifecycleGateState.CLOSED_COLD_START,
        epoch = LifecycleEpoch(INITIAL_EPOCH),
        activeGeneration = null,
    )

    @Volatile
    private var closed: Boolean = false

    override fun currentSnapshot(): LifecycleGateSnapshot = snapshot

    /**
     * Returns `Success(true)` ONLY when the gate is open ([LifecycleGateState.READY_FOR_SIGN_IN])
     * and durable on-disk checks confirm zero pending markers and zero leftover cache artifacts.
     */
    fun isSignInAllowed(): IntegrationResult<Boolean> {
        lifecycleLock.lock()
        try {
            if (closed) return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            if (snapshot.state != LifecycleGateState.READY_FOR_SIGN_IN) {
                return IntegrationResult.Success(false)
            }
            return try {
                fileOps.withProcessLock(lockFile) {
                    val clean = verifyAllCleanOnDiskLocked()
                    when (clean) {
                        is IntegrationResult.Success -> {
                            if (!clean.value) {
                                transitionToCleanupPendingLocked(advanceEpoch = false)
                                IntegrationResult.Success(false)
                            } else {
                                IntegrationResult.Success(true)
                            }
                        }
                        is IntegrationResult.Failure -> {
                            transitionToCleanupPendingLocked(advanceEpoch = false)
                            clean
                        }
                    }
                }
            } catch (_: Exception) {
                transitionToCleanupPendingLocked(advanceEpoch = false)
                IntegrationResult.Failure(IntegrationErrorCode.SESSION_READ_FAILED)
            }
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Executes cold-start durable cleanup of any prior session ciphertext, Keystore key,
     * and ALL registered private cache namespaces.
     *
     * Never restores any session. Opens the sign-in gate ONLY after full deletion is confirmed.
     */
    fun runColdStartCleanup(): IntegrationResult<LifecycleEpoch> {
        lifecycleLock.lock()
        try {
            if (closed) return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            if (snapshot.state == LifecycleGateState.ACTIVE_SESSION) {
                return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }
            return executeSerializedCleanupLocked()
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Commits an explicit fresh sign-in into the Android Keystore session store.
     *
     * Requires the gate to be in [LifecycleGateState.READY_FOR_SIGN_IN] with verified clean
     * on-disk state. Distinguishes proven no-commit ([IntegrationErrorCode.SESSION_WRITE_FAILED])
     * from uncertain commit ([IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN]), which immediately
     * enters fail-closed [LifecycleGateState.CLEANUP_PENDING].
     */
    fun commitSignIn(
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        generation: Long,
        cookieHeaderUtf8: ByteArray,
        clientId: String,
    ): IntegrationResult<ActiveSessionToken> {
        if (generation < 0L) {
            return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
        }
        lifecycleLock.lock()
        try {
            if (closed) return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            when (snapshot.state) {
                LifecycleGateState.CLOSED_COLD_START ->
                    return IntegrationResult.Failure(IntegrationErrorCode.GATE_CLOSED)
                LifecycleGateState.CLEANUP_PENDING ->
                    return IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_PENDING)
                LifecycleGateState.ACTIVE_SESSION ->
                    return IntegrationResult.Failure(IntegrationErrorCode.GENERATION_MISMATCH)
                LifecycleGateState.READY_FOR_SIGN_IN -> Unit
            }

            return try {
                fileOps.withProcessLock(lockFile) {
                    val clean = verifyAllCleanOnDiskLocked()
                    when (clean) {
                        is IntegrationResult.Failure -> {
                            transitionToCleanupPendingLocked(advanceEpoch = true)
                            return@withProcessLock IntegrationResult.Failure(
                                IntegrationErrorCode.CLEANUP_PENDING,
                            )
                        }
                        is IntegrationResult.Success -> {
                            if (!clean.value) {
                                transitionToCleanupPendingLocked(advanceEpoch = true)
                                return@withProcessLock IntegrationResult.Failure(
                                    IntegrationErrorCode.CLEANUP_PENDING,
                                )
                            }
                        }
                    }

                    when (val saved = sessionBridge.saveAtomic(
                        regionWireCode = regionWireCode,
                        dsidUtf8 = dsidUtf8,
                        generation = generation,
                        cookieHeaderUtf8 = cookieHeaderUtf8,
                        clientId = clientId,
                    )) {
                        is SessionStoreResult.Success -> {
                            val nextEpoch = LifecycleEpoch(snapshot.epoch.value + 1L)
                            val gen = AccountGeneration(generation)
                            snapshot = LifecycleGateSnapshot(
                                state = LifecycleGateState.ACTIVE_SESSION,
                                epoch = nextEpoch,
                                activeGeneration = gen,
                            )
                            IntegrationResult.Success(ActiveSessionToken(nextEpoch, gen))
                        }
                        is SessionStoreResult.Failure -> {
                            when (saved.error) {
                                SessionStoreError.WRITE_FAILED -> {
                                    // Proven no-commit: prior clean state unchanged.
                                    IntegrationResult.Failure(IntegrationErrorCode.SESSION_WRITE_FAILED)
                                }
                                SessionStoreError.COMMIT_UNCERTAIN,
                                SessionStoreError.CLEANUP_FAILED,
                                SessionStoreError.READ_FAILED,
                                -> {
                                    // Uncertain commit: immediately enter fail-closed CleanupPending.
                                    enterUncertainCommitQuarantineLocked()
                                    IntegrationResult.Failure(
                                        IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN,
                                    )
                                }
                            }
                        }
                    }
                }
            } catch (_: Throwable) {
                enterUncertainCommitQuarantineLocked()
                IntegrationResult.Failure(IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN)
            }
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Serialized logout that immediately invalidates the active epoch/generation, enters
     * [LifecycleGateState.CLEANUP_PENDING], and durably deletes session ciphertext, Keystore key,
     * and ALL registered private cache namespaces.
     *
     * When [expectedEpoch] is provided and does not match the current epoch, this call is a
     * pure no-op returning [IntegrationErrorCode.STALE_EPOCH] so a stale logout from an earlier
     * account can never disturb a newer account.
     */
    fun logout(expectedEpoch: LifecycleEpoch? = null): IntegrationResult<LifecycleEpoch> {
        lifecycleLock.lock()
        try {
            if (closed) return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            if (expectedEpoch != null && expectedEpoch != snapshot.epoch) {
                return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }
            // Fence all in-flight I/O and presentation immediately before touching disk.
            transitionToCleanupPendingLocked(advanceEpoch = true)
            return executeSerializedCleanupLocked(advanceEpochBeforeCleanup = false)
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Retries durable cleanup when the gate is closed or in [LifecycleGateState.CLEANUP_PENDING].
     *
     * Prohibits stale cleanup of a new account:
     * - If [expectedEpoch] is provided and does not match the current epoch -> pure no-op
     *   returning [IntegrationErrorCode.STALE_EPOCH].
     * - If an [LifecycleGateState.ACTIVE_SESSION] is currently active -> pure no-op returning
     *   [IntegrationErrorCode.STALE_EPOCH] (callers must invoke [logout] to tear down an active session).
     */
    fun retryCleanup(expectedEpoch: LifecycleEpoch? = null): IntegrationResult<LifecycleEpoch> {
        lifecycleLock.lock()
        try {
            if (closed) return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            if (expectedEpoch != null && expectedEpoch != snapshot.epoch) {
                return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }
            if (snapshot.state == LifecycleGateState.ACTIVE_SESSION) {
                return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }
            return executeSerializedCleanupLocked(advanceEpochBeforeCleanup = false)
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Releases in-process single-owner registration (for controlled lifecycle shutdown or
     * process-death simulation in tests).
     */
    override fun close() {
        lifecycleLock.lock()
        try {
            if (!closed) {
                closed = true
                SingleOwnerScopeRegistry.release(ownerKey, this)
            }
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Enters fail-closed `CLEANUP_PENDING` quarantine when an unexpected `Throwable` occurs on
     * the native JNI save boundary.
     */
    internal fun markUncertainFromNativeBoundary() {
        lifecycleLock.lock()
        try {
            if (!closed) {
                enterUncertainCommitQuarantineLocked()
            }
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Marks durable cleanup pending across both coordinator and Keystore session store when
     * invoked from the native JNI `markCleanupPending()` callback.
     */
    internal fun markCleanupPendingFromNativeBoundary(): IntegrationResult<Unit> {
        lifecycleLock.lock()
        try {
            if (closed) return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            transitionToCleanupPendingLocked(advanceEpoch = true)
            return try {
                fileOps.withProcessLock(lockFile) {
                    armCoordinatorMarkerDurableLocked()
                    when (sessionBridge.markCleanupPending()) {
                        is SessionStoreResult.Success -> IntegrationResult.Success(Unit)
                        is SessionStoreResult.Failure ->
                            IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
                    }
                }
            } catch (_: Throwable) {
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
            }
        } finally {
            lifecycleLock.unlock()
        }
    }

    private fun executeSerializedCleanupLocked(
        advanceEpochBeforeCleanup: Boolean = true,
    ): IntegrationResult<LifecycleEpoch> {
        if (advanceEpochBeforeCleanup || snapshot.state != LifecycleGateState.CLEANUP_PENDING) {
            transitionToCleanupPendingLocked(advanceEpoch = advanceEpochBeforeCleanup)
        }

        var cleanupDurablyConfirmed = false
        return try {
            fileOps.withProcessLock(lockFile) {
                // Step 1: Durably arm coordinator cleanup marker BEFORE deleting anything so
                // process death mid-cleanup remains fail-closed across restarts.
                armCoordinatorMarkerDurableLocked()

                // Step 2: Mark session store cleanup pending (persists store marker + deletes
                // session ciphertext/intent/temp).
                val marked = sessionBridge.markCleanupPending()
                if (marked is SessionStoreResult.Failure) {
                    bestEffortDeleteAllCachesLocked()
                    return@withProcessLock IntegrationResult.Failure(
                        IntegrationErrorCode.CLEANUP_FAILED,
                    )
                }

                // Step 3: Durably wipe ALL registered private cache namespaces.
                for (cleaner in cacheCleaners) {
                    val deleted = cleaner.deleteAllNamespacesDurable()
                    if (deleted is IntegrationResult.Failure) {
                        return@withProcessLock IntegrationResult.Failure(
                            IntegrationErrorCode.CLEANUP_FAILED,
                        )
                    }
                    val remaining = cleaner.hasAnyArtifacts()
                    if (remaining !is IntegrationResult.Success || remaining.value) {
                        return@withProcessLock IntegrationResult.Failure(
                            IntegrationErrorCode.CLEANUP_FAILED,
                        )
                    }
                }

                // Step 4: Complete session store cleanup (deletes Keystore key + verifies !hasKey()
                // + removes store cleanup.pending).
                val completed = sessionBridge.completeCleanup()
                if (completed is SessionStoreResult.Failure) {
                    return@withProcessLock IntegrationResult.Failure(
                        IntegrationErrorCode.CLEANUP_FAILED,
                    )
                }

                // Step 5: Re-verify session store and all private cache namespaces are clean.
                val storePending = sessionBridge.isCleanupPending()
                if (storePending !is SessionStoreResult.Success || storePending.value) {
                    return@withProcessLock IntegrationResult.Failure(
                        IntegrationErrorCode.CLEANUP_FAILED,
                    )
                }
                for (cleaner in cacheCleaners) {
                    val remaining = cleaner.hasAnyArtifacts()
                    if (remaining !is IntegrationResult.Success || remaining.value) {
                        return@withProcessLock IntegrationResult.Failure(
                            IntegrationErrorCode.CLEANUP_FAILED,
                        )
                    }
                }

                // Step 6: Remove coordinator cleanup marker durably ONLY after every artifact
                // and Keystore key is confirmed gone.
                fileOps.deleteIfExistsDurable(stateDir, coordinatorMarkerFile)
                cleanupDurablyConfirmed = true

                // Advance epoch on transition to READY_FOR_SIGN_IN so any overlapping stale retry
                // holding the previous CLEANUP_PENDING epoch becomes a STALE_EPOCH no-op.
                val readyEpoch = LifecycleEpoch(snapshot.epoch.value + 1L)
                snapshot = LifecycleGateSnapshot(
                    state = LifecycleGateState.READY_FOR_SIGN_IN,
                    epoch = readyEpoch,
                    activeGeneration = null,
                )
                IntegrationResult.Success(readyEpoch)
            }
        } catch (_: Throwable) {
            if (cleanupDurablyConfirmed) {
                IntegrationResult.Success(snapshot.epoch)
            } else {
                transitionToCleanupPendingLocked(advanceEpoch = false)
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
            }
        }
    }

    private fun enterUncertainCommitQuarantineLocked() {
        transitionToCleanupPendingLocked(advanceEpoch = true)
        try {
            fileOps.writeQuarantineMarkerBestEffort(
                dir = stateDir,
                targetFile = coordinatorMarkerFile,
                tempFile = createCoordinatorTempFile(),
                bytes = COORDINATOR_MARKER_PAYLOAD,
            )
        } catch (_: Exception) {
            // In-process CLEANUP_PENDING state still blocks sign-in.
        }
        bestEffortDeleteAllCachesLocked()
    }

    private fun transitionToCleanupPendingLocked(advanceEpoch: Boolean) {
        val nextEpoch = if (advanceEpoch) {
            LifecycleEpoch(snapshot.epoch.value + 1L)
        } else {
            snapshot.epoch
        }
        snapshot = LifecycleGateSnapshot(
            state = LifecycleGateState.CLEANUP_PENDING,
            epoch = nextEpoch,
            activeGeneration = null,
        )
    }

    private fun verifyAllCleanOnDiskLocked(): IntegrationResult<Boolean> {
        val markerPresent = try {
            isCoordinatorMarkerPresentLocked()
        } catch (_: Exception) {
            return IntegrationResult.Failure(IntegrationErrorCode.SESSION_READ_FAILED)
        }
        if (markerPresent) return IntegrationResult.Success(false)

        when (val storePending = sessionBridge.isCleanupPending()) {
            is SessionStoreResult.Failure ->
                return IntegrationResult.Failure(IntegrationErrorCode.SESSION_READ_FAILED)
            is SessionStoreResult.Success ->
                if (storePending.value) return IntegrationResult.Success(false)
        }

        for (cleaner in cacheCleaners) {
            when (val hasArtifacts = cleaner.hasAnyArtifacts()) {
                is IntegrationResult.Failure -> return hasArtifacts
                is IntegrationResult.Success ->
                    if (hasArtifacts.value) return IntegrationResult.Success(false)
            }
        }

        return IntegrationResult.Success(true)
    }

    @Throws(IOException::class)
    private fun isCoordinatorMarkerPresentLocked(): Boolean {
        when (fileOps.probeDirectory(stateDir)) {
            DirPresence.ABSENT -> return false
            DirPresence.NON_DIRECTORY -> throw IOException("Coordinator state path is not a directory")
            DirPresence.DIRECTORY -> Unit
        }
        return when (fileOps.probe(coordinatorMarkerFile)) {
            FilePresence.ABSENT -> false
            FilePresence.REGULAR_FILE -> true
            FilePresence.NON_REGULAR_ENTRY ->
                throw IOException("Coordinator marker path is not a regular file")
        }
    }

    @Throws(IOException::class)
    private fun armCoordinatorMarkerDurableLocked() {
        fileOps.writeAtomicDurable(
            dir = stateDir,
            targetFile = coordinatorMarkerFile,
            tempFile = createCoordinatorTempFile(),
            bytes = COORDINATOR_MARKER_PAYLOAD,
        )
    }

    private fun bestEffortDeleteAllCachesLocked() {
        for (cleaner in cacheCleaners) {
            try {
                cleaner.deleteAllNamespacesDurable()
            } catch (_: Exception) {
                // Best-effort during quarantine; retryCleanup will verify full deletion.
            }
        }
    }

    private fun createCoordinatorTempFile(): File =
        File(stateDir, ".tmp.${UUID.randomUUID()}.coord")

    companion object {
        private const val INITIAL_EPOCH: Long = 1L
        internal const val ROOT_SUBDIR: String = "acloudroid_lifecycle_coordinator"
        internal const val COORDINATOR_CLEANUP_MARKER_NAME: String = "coordinator.cleanup.pending"
        private val COORDINATOR_MARKER_PAYLOAD: ByteArray =
            "ACSS_COORDINATOR_CLEANUP_V1".toByteArray(Charsets.UTF_8)

        /**
         * Claims exclusive single-owner control over [storeScope] rooted in
         * `context.applicationContext.noBackupFilesDir`.
         *
         * Returns [IntegrationErrorCode.OWNER_CONFLICT] if another coordinator already owns
         * this canonical scope in the current process.
         */
        fun createSingleOwner(
            context: Context,
            sessionBridge: KeystoreSessionBridge,
            cacheCleaners: List<PrivateCacheNamespaceCleaner>,
            storeScope: String = AndroidKeystoreSessionStore.DEFAULT_SCOPE,
        ): IntegrationResult<ColdStartSessionCoordinator> {
            if (!AndroidKeystoreSessionStore.isValidStoreScope(storeScope)) {
                return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
            }
            val appContext = context.applicationContext ?: context
            val noBackupRoot = appContext.noBackupFilesDir
                ?: return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            val stateDir = File(File(noBackupRoot, ROOT_SUBDIR), storeScope)
            val lockFile = File(noBackupRoot, ".acloudroid_coordinator.$storeScope.lock")
            return createSingleOwnerInternal(
                sessionBridge = sessionBridge,
                cacheCleaners = cacheCleaners,
                stateDir = stateDir,
                lockFile = lockFile,
                fileOps = PosixFileStorageOps(),
                storeScope = storeScope,
            )
        }

        internal fun createSingleOwnerInternal(
            sessionBridge: KeystoreSessionBridge,
            cacheCleaners: List<PrivateCacheNamespaceCleaner>,
            stateDir: File,
            lockFile: File,
            fileOps: FileStorageOps = PosixFileStorageOps(),
            storeScope: String = AndroidKeystoreSessionStore.DEFAULT_SCOPE,
        ): IntegrationResult<ColdStartSessionCoordinator> {
            val ownerKey = SingleOwnerScopeRegistry.canonicalScopeKey(stateDir, storeScope)
            val coordinator = ColdStartSessionCoordinator(
                sessionBridge = sessionBridge,
                cacheCleaners = cacheCleaners.toList(),
                stateDir = stateDir,
                lockFile = lockFile,
                fileOps = fileOps,
                ownerKey = ownerKey,
            )
            if (!SingleOwnerScopeRegistry.tryAcquire(ownerKey, coordinator)) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
            return IntegrationResult.Success(coordinator)
        }
    }
}
