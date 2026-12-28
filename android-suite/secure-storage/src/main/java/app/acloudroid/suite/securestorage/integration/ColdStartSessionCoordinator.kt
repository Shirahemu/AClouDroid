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
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock

/**
 * Authoritative binding for an active session, ensuring active cookie-refresh writes cannot
 * cross accounts, regions, clientIds, generations, or owner incarnations.
 */
private class ActiveSessionBinding(
    val ownerIncarnation: OwnerIncarnation,
    val generation: AccountGeneration,
    val regionWireCode: Byte,
    private val dsidSha256: ByteArray,
    val clientId: String,
) {
    fun matches(
        ownerIncarnation: OwnerIncarnation,
        generation: Long,
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        clientId: String,
    ): Boolean {
        if (this.ownerIncarnation != ownerIncarnation) return false
        if (this.generation.value != generation) return false
        if (this.regionWireCode != regionWireCode) return false
        if (this.clientId != clientId) return false
        val incomingHash = sha256(dsidUtf8)
        return try {
            MessageDigest.isEqual(this.dsidSha256, incomingHash)
        } finally {
            incomingHash.fill(0)
        }
    }

    fun wipe() {
        dsidSha256.fill(0)
    }

    override fun toString(): String =
        "ActiveSessionBinding(incarnation=$ownerIncarnation, generation=$generation, dsid=[REDACTED])"

    companion object {
        fun create(
            ownerIncarnation: OwnerIncarnation,
            generation: AccountGeneration,
            regionWireCode: Byte,
            dsidUtf8: ByteArray,
            clientId: String,
        ): ActiveSessionBinding = ActiveSessionBinding(
            ownerIncarnation = ownerIncarnation,
            generation = generation,
            regionWireCode = regionWireCode,
            dsidSha256 = sha256(dsidUtf8),
            clientId = clientId,
        )

        private fun sha256(bytes: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}

/**
 * Single-owner, serialized cold-start & session lifecycle coordinator.
 *
 * Enforces the integration contract:
 * 1. **Single owner / single process**: enforces exclusive non-reusable [OwnerIncarnation]
 *    authority per canonical scope in-process (sharing one [CanonicalScopeAuthority.scopeLock]
 *    across incarnations) and acquires a stable parent-anchored POSIX `FileLock` in
 *    `noBackupFilesDir` for same-UID cross-process serialization.
 * 2. **Gate closed on cold start & no restore**: starts in [LifecycleGateState.CLOSED_COLD_START]
 *    and opens ([LifecycleGateState.READY_FOR_SIGN_IN]) ONLY after confirmed durable deletion of
 *    session ciphertext, Keystore key, and ALL registered [PrivateCacheNamespaceCleaner]s.
 * 3. **Strict serialization**: startup cleanup, logout, retry cleanup, sign-in commit, and
 *    active-session cookie refresh all serialize under `lifecycleLock` (strict lock order:
 *    `lifecycleLock -> authority.scopeLock -> cacheLock`).
 * 4. **Active-session atomic update**: [updateActiveSession] allows cookie refresh / authenticated
 *    request persistence on the exact same authoritative `(ownerIncarnation, generation, region,
 *    dsid, clientId)` binding without changing the UI epoch or replacing the session. Proven
 *    no-commit (`WRITE_FAILED`) leaves the active session intact; `COMMIT_UNCERTAIN` immediately
 *    invalidates the active session and enters `CLEANUP_PENDING`.
 * 5. **Authority revocation & drain before ownership release**: [close] revokes this owner's
 *    [ScopeAuthorityLease] and drains/cancels all attached caches BEFORE releasing the scope slot.
 */
class ColdStartSessionCoordinator internal constructor(
    private val sessionBridge: KeystoreSessionBridge,
    private val cacheCleaners: List<PrivateCacheNamespaceCleaner>,
    private val stateDir: File,
    private val lockFile: File,
    private val fileOps: FileStorageOps,
    private val authorityLease: ScopeAuthorityLease,
) : EpochLivenessOracle, AutoCloseable {

    private val lifecycleLock = ReentrantLock()
    private val coordinatorMarkerFile = File(stateDir, COORDINATOR_CLEANUP_MARKER_NAME)
    private var activeBinding: ActiveSessionBinding? = null

    val ownerIncarnation: OwnerIncarnation
        get() = authorityLease.incarnation

    @Volatile
    private var snapshot: LifecycleGateSnapshot = LifecycleGateSnapshot(
        state = LifecycleGateState.CLOSED_COLD_START,
        epoch = SingleOwnerScopeRegistry.nextInitialEpoch(),
        activeGeneration = null,
        ownerIncarnation = authorityLease.incarnation,
    )

    @Volatile
    private var closed: Boolean = false

    internal fun scopeAuthorityLease(): ScopeAuthorityLease = authorityLease

    override fun currentSnapshot(): LifecycleGateSnapshot = snapshot

    /**
     * Returns `Success(true)` ONLY when the gate is open ([LifecycleGateState.READY_FOR_SIGN_IN])
     * and durable on-disk checks confirm zero pending markers and zero leftover cache artifacts.
     */
    fun isSignInAllowed(): IntegrationResult<Boolean> {
        lifecycleLock.lock()
        try {
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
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
            } catch (_: Throwable) {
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
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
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
     * on-disk state. To refresh cookies on an already-active session, use [updateActiveSession].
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
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
            return commitSignInLocked(
                regionWireCode = regionWireCode,
                dsidUtf8 = dsidUtf8,
                generation = generation,
                cookieHeaderUtf8 = cookieHeaderUtf8,
                clientId = clientId,
            )
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Atomically updates persisted session cookies for the currently active session on the exact
     * same authoritative `(ownerIncarnation, generation, region, dsid, clientId)` binding WITHOUT
     * changing the UI epoch or replacing the session.
     *
     * - Stale epoch or any binding mismatch (generation, region, DSID, clientId, or owner
     *   incarnation) is rejected fail-closed without modifying persisted state or UI epoch.
     * - Proven no-commit (`WRITE_FAILED`) preserves the prior committed record and active session.
     * - Uncertain commit (`COMMIT_UNCERTAIN`) immediately invalidates the active session, advances
     *   epoch, and enters fail-closed `CLEANUP_PENDING`.
     */
    fun updateActiveSession(
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        generation: Long,
        cookieHeaderUtf8: ByteArray,
        clientId: String,
        expectedEpoch: LifecycleEpoch? = null,
    ): IntegrationResult<ActiveSessionToken> {
        if (generation < 0L) {
            return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
        }
        lifecycleLock.lock()
        try {
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
            return updateActiveSessionLocked(
                regionWireCode = regionWireCode,
                dsidUtf8 = dsidUtf8,
                generation = generation,
                cookieHeaderUtf8 = cookieHeaderUtf8,
                clientId = clientId,
                expectedEpoch = expectedEpoch,
            )
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Serialized JNI-boundary save entrypoint that dispatches atomically under `lifecycleLock`:
     * - `READY_FOR_SIGN_IN` -> initial sign-in commit ([commitSignInLocked]).
     * - `ACTIVE_SESSION` -> active cookie refresh update ([updateActiveSessionLocked]) on the
     *   same authoritative binding without changing UI epoch.
     * - `CLOSED_COLD_START` / `CLEANUP_PENDING` -> fail-closed rejection.
     */
    internal fun saveSessionFromNativeBoundary(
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
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
            return when (snapshot.state) {
                LifecycleGateState.READY_FOR_SIGN_IN -> commitSignInLocked(
                    regionWireCode = regionWireCode,
                    dsidUtf8 = dsidUtf8,
                    generation = generation,
                    cookieHeaderUtf8 = cookieHeaderUtf8,
                    clientId = clientId,
                )
                LifecycleGateState.ACTIVE_SESSION -> updateActiveSessionLocked(
                    regionWireCode = regionWireCode,
                    dsidUtf8 = dsidUtf8,
                    generation = generation,
                    cookieHeaderUtf8 = cookieHeaderUtf8,
                    clientId = clientId,
                    expectedEpoch = null,
                )
                LifecycleGateState.CLOSED_COLD_START ->
                    IntegrationResult.Failure(IntegrationErrorCode.GATE_CLOSED)
                LifecycleGateState.CLEANUP_PENDING ->
                    IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_PENDING)
            }
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Serialized logout that immediately invalidates the active epoch/generation/binding, enters
     * [LifecycleGateState.CLEANUP_PENDING], and durably deletes session ciphertext, Keystore key,
     * and ALL registered private cache namespaces.
     *
     * When [expectedEpoch] is provided and does not match the current epoch, this call is a
     * pure no-op returning [IntegrationErrorCode.STALE_EPOCH].
     */
    fun logout(expectedEpoch: LifecycleEpoch? = null): IntegrationResult<LifecycleEpoch> {
        lifecycleLock.lock()
        try {
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
            if (expectedEpoch != null && expectedEpoch != snapshot.epoch) {
                return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }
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
     *   [IntegrationErrorCode.STALE_EPOCH].
     */
    fun retryCleanup(expectedEpoch: LifecycleEpoch? = null): IntegrationResult<LifecycleEpoch> {
        lifecycleLock.lock()
        try {
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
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
     * Revokes this owner's authority, drains/cancels all attached caches (closing open staging
     * descriptors and invalidating in-flight reads), and ONLY THEN releases the single-owner
     * scope slot so a subsequent owner incarnation may claim the scope safely.
     */
    override fun close() {
        lifecycleLock.lock()
        try {
            if (closed) return
            closed = true
            clearActiveBindingLocked()
            snapshot = LifecycleGateSnapshot(
                state = LifecycleGateState.CLOSED_COLD_START,
                epoch = LifecycleEpoch(snapshot.epoch.value + 1L),
                activeGeneration = null,
                ownerIncarnation = authorityLease.incarnation,
            )
            // Step 1: Revoke owner authority BEFORE releasing scope ownership.
            SingleOwnerScopeRegistry.revokeAuthority(authorityLease)
            // Step 2: Drain/cancel all active sinks, staging leases, and reads on attached caches.
            for (cleaner in cacheCleaners) {
                try {
                    cleaner.revokeAuthorityAndDrain()
                } catch (_: Throwable) {
                    // Best-effort drain; authority is already revoked.
                }
            }
            // Step 3: Release single-owner slot only after authority revocation & drain complete.
            SingleOwnerScopeRegistry.releaseOwnerSlot(authorityLease)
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
            if (isAuthoritativeOwnerLocked()) {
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
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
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

    private fun commitSignInLocked(
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        generation: Long,
        cookieHeaderUtf8: ByteArray,
        clientId: String,
    ): IntegrationResult<ActiveSessionToken> {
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
                        clearActiveBindingLocked()
                        activeBinding = ActiveSessionBinding.create(
                            ownerIncarnation = authorityLease.incarnation,
                            generation = gen,
                            regionWireCode = regionWireCode,
                            dsidUtf8 = dsidUtf8,
                            clientId = clientId,
                        )
                        snapshot = LifecycleGateSnapshot(
                            state = LifecycleGateState.ACTIVE_SESSION,
                            epoch = nextEpoch,
                            activeGeneration = gen,
                            ownerIncarnation = authorityLease.incarnation,
                        )
                        IntegrationResult.Success(
                            ActiveSessionToken(nextEpoch, gen, authorityLease.incarnation),
                        )
                    }
                    is SessionStoreResult.Failure -> {
                        when (saved.error) {
                            SessionStoreError.WRITE_FAILED -> {
                                IntegrationResult.Failure(IntegrationErrorCode.SESSION_WRITE_FAILED)
                            }
                            SessionStoreError.COMMIT_UNCERTAIN,
                            SessionStoreError.CLEANUP_FAILED,
                            SessionStoreError.READ_FAILED,
                            -> {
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
    }

    private fun updateActiveSessionLocked(
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        generation: Long,
        cookieHeaderUtf8: ByteArray,
        clientId: String,
        expectedEpoch: LifecycleEpoch?,
    ): IntegrationResult<ActiveSessionToken> {
        if (snapshot.state != LifecycleGateState.ACTIVE_SESSION) {
            return when (snapshot.state) {
                LifecycleGateState.CLOSED_COLD_START ->
                    IntegrationResult.Failure(IntegrationErrorCode.GATE_CLOSED)
                LifecycleGateState.CLEANUP_PENDING ->
                    IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_PENDING)
                LifecycleGateState.READY_FOR_SIGN_IN ->
                    IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
                LifecycleGateState.ACTIVE_SESSION ->
                    IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }
        }
        if (expectedEpoch != null && expectedEpoch != snapshot.epoch) {
            return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
        }
        val binding = activeBinding
            ?: return IntegrationResult.Failure(IntegrationErrorCode.GENERATION_MISMATCH)
        if (!binding.matches(
                ownerIncarnation = authorityLease.incarnation,
                generation = generation,
                regionWireCode = regionWireCode,
                dsidUtf8 = dsidUtf8,
                clientId = clientId,
            )
        ) {
            return IntegrationResult.Failure(IntegrationErrorCode.GENERATION_MISMATCH)
        }

        return try {
            fileOps.withProcessLock(lockFile) {
                // Verify no pending cleanup/revocation marker appeared on disk.
                val markerPresent = try {
                    isCoordinatorMarkerPresentLocked()
                } catch (_: Throwable) {
                    enterUncertainCommitQuarantineLocked()
                    return@withProcessLock IntegrationResult.Failure(
                        IntegrationErrorCode.CLEANUP_PENDING,
                    )
                }
                if (markerPresent) {
                    transitionToCleanupPendingLocked(advanceEpoch = true)
                    return@withProcessLock IntegrationResult.Failure(
                        IntegrationErrorCode.CLEANUP_PENDING,
                    )
                }
                when (val storePending = sessionBridge.isCleanupPending()) {
                    is SessionStoreResult.Failure -> {
                        enterUncertainCommitQuarantineLocked()
                        return@withProcessLock IntegrationResult.Failure(
                            IntegrationErrorCode.CLEANUP_PENDING,
                        )
                    }
                    is SessionStoreResult.Success -> {
                        if (storePending.value) {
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
                        // Active cookie refresh succeeded: keep UI epoch and active session binding UNCHANGED.
                        IntegrationResult.Success(
                            ActiveSessionToken(
                                epoch = snapshot.epoch,
                                generation = binding.generation,
                                ownerIncarnation = authorityLease.incarnation,
                            ),
                        )
                    }
                    is SessionStoreResult.Failure -> {
                        when (saved.error) {
                            SessionStoreError.WRITE_FAILED -> {
                                // Proven no-commit: prior committed cookies and active session stay intact.
                                IntegrationResult.Failure(IntegrationErrorCode.SESSION_WRITE_FAILED)
                            }
                            SessionStoreError.COMMIT_UNCERTAIN,
                            SessionStoreError.CLEANUP_FAILED,
                            SessionStoreError.READ_FAILED,
                            -> {
                                // Uncertain durability: invalidate active session & enter CleanupPending.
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
    }

    private fun executeSerializedCleanupLocked(
        advanceEpochBeforeCleanup: Boolean = true,
    ): IntegrationResult<LifecycleEpoch> {
        if (!isAuthoritativeOwnerLocked()) {
            return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
        }
        if (advanceEpochBeforeCleanup || snapshot.state != LifecycleGateState.CLEANUP_PENDING) {
            transitionToCleanupPendingLocked(advanceEpoch = advanceEpochBeforeCleanup)
        }

        var cleanupDurablyConfirmed = false
        return try {
            fileOps.withProcessLock(lockFile) {
                if (!isAuthoritativeOwnerLocked()) {
                    return@withProcessLock IntegrationResult.Failure(
                        IntegrationErrorCode.OWNER_CONFLICT,
                    )
                }

                // Step 1: Durably arm coordinator cleanup marker BEFORE deleting anything.
                armCoordinatorMarkerDurableLocked()

                // Step 2: Mark session store cleanup pending.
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

                // Step 4: Complete session store cleanup (deletes Keystore key + verifies !hasKey()).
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

                val readyEpoch = LifecycleEpoch(snapshot.epoch.value + 1L)
                snapshot = LifecycleGateSnapshot(
                    state = LifecycleGateState.READY_FOR_SIGN_IN,
                    epoch = readyEpoch,
                    activeGeneration = null,
                    ownerIncarnation = authorityLease.incarnation,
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

    private fun isAuthoritativeOwnerLocked(): Boolean =
        !closed && authorityLease.isAuthoritative()

    private fun clearActiveBindingLocked() {
        activeBinding?.wipe()
        activeBinding = null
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
        } catch (_: Throwable) {
            // In-process CLEANUP_PENDING state still blocks sign-in.
        }
        bestEffortDeleteAllCachesLocked()
    }

    private fun transitionToCleanupPendingLocked(advanceEpoch: Boolean) {
        clearActiveBindingLocked()
        val nextEpoch = if (advanceEpoch) {
            LifecycleEpoch(snapshot.epoch.value + 1L)
        } else {
            snapshot.epoch
        }
        snapshot = LifecycleGateSnapshot(
            state = LifecycleGateState.CLEANUP_PENDING,
            epoch = nextEpoch,
            activeGeneration = null,
            ownerIncarnation = authorityLease.incarnation,
        )
    }

    private fun verifyAllCleanOnDiskLocked(): IntegrationResult<Boolean> {
        val markerPresent = try {
            isCoordinatorMarkerPresentLocked()
        } catch (_: Throwable) {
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
            } catch (_: Throwable) {
                // Best-effort during quarantine; retryCleanup will verify full deletion.
            }
        }
    }

    private fun createCoordinatorTempFile(): File =
        File(stateDir, ".tmp.${UUID.randomUUID()}.coord")

    companion object {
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
            val incarnation = SingleOwnerScopeRegistry.nextIncarnation()
            val lease = SingleOwnerScopeRegistry.tryAcquire(ownerKey, incarnation)
                ?: return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            return IntegrationResult.Success(
                ColdStartSessionCoordinator(
                    sessionBridge = sessionBridge,
                    cacheCleaners = cacheCleaners.toList(),
                    stateDir = stateDir,
                    lockFile = lockFile,
                    fileOps = fileOps,
                    authorityLease = lease,
                ),
            )
        }
    }
}
