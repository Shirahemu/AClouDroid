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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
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

private data class AuthorizedSignInAttempt(
    val id: SignInAttemptId,
    val ownerIncarnation: OwnerIncarnation,
    val readyEpoch: LifecycleEpoch,
    val expectedRegionWireCode: Byte? = null,
    val expectedGeneration: Long? = null,
    val expectedClientId: String? = null,
)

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
 * 3. **Explicit sign-in authorization**: native `saveAtomic` in `READY_FOR_SIGN_IN` requires an
 *    explicit [authorizeSignInAttempt] bound to `(ownerIncarnation, readyEpoch)`, preventing a
 *    late native cookie-refresh callback after logout from being accepted as a new sign-in.
 * 4. **Strict lock-safe quarantine**: durable marker writes and destructive cache cleanup run
 *    STRICTLY inside `fileOps.withProcessLock(lockFile)`; if OS process lock acquisition fails,
 *    only in-memory invalidation (`CLEANUP_PENDING`) occurs with zero un-locked destructive fallback.
 * 5. **Non-blocking `close()` & gated ownership handoff**: revokes authority and signals cache
 *    cancellation under `lifecycleLock`, releases `lifecycleLock`, drains active readers and
 *    native writers OUTSIDE `lifecycleLock`, and releases the scope slot ONLY when all caches
 *    have fully drained.
 */
class ColdStartSessionCoordinator internal constructor(
    private val sessionBridge: KeystoreSessionBridge,
    private val cacheCleaners: List<PrivateCacheNamespaceCleaner>,
    private val stateDir: File,
    private val lockFile: File,
    private val fileOps: FileStorageOps,
    private val authorityLease: ScopeAuthorityLease,
    private val closeDrainTimeoutMillis: Long = DEFAULT_CLOSE_DRAIN_TIMEOUT_MILLIS,
    private val signInAttemptIdGenerator: MonotonicSignInAttemptIdGenerator =
        SingleOwnerScopeRegistry.signInAttemptIdGenerator(),
) : EpochLivenessOracle, AutoCloseable {

    private val lifecycleLock = ReentrantLock()
    private val coordinatorMarkerFile = File(stateDir, COORDINATOR_CLEANUP_MARKER_NAME)
    private val retiredSessionGenerations = HashSet<Long>()
    private var activeBinding: ActiveSessionBinding? = null
    private var authorizedSignInAttempt: AuthorizedSignInAttempt? = null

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
     * Authorizes a single explicit fresh sign-in attempt on the current `(ownerIncarnation, readyEpoch)`,
     * superseding any previously armed attempt.
     *
     * Optional [expectedRegionWireCode], [expectedGeneration], and [expectedClientId] further pin
     * the authorized attempt so a stale callback cannot hijack it. Consumed on commit and
     * automatically cleared on cancel, logout, cleanup, quarantine, or close.
     */
    fun authorizeSignInAttempt(
        expectedEpoch: LifecycleEpoch? = null,
        expectedRegionWireCode: Byte? = null,
        expectedGeneration: Long? = null,
        expectedClientId: String? = null,
    ): IntegrationResult<SignInAttemptId> {
        if (expectedGeneration != null && expectedGeneration < 0L) {
            return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
        }
        lifecycleLock.lock()
        try {
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
            if (snapshot.state != LifecycleGateState.READY_FOR_SIGN_IN) {
                return IntegrationResult.Failure(
                    when (snapshot.state) {
                        LifecycleGateState.CLOSED_COLD_START -> IntegrationErrorCode.GATE_CLOSED
                        LifecycleGateState.CLEANUP_PENDING -> IntegrationErrorCode.CLEANUP_PENDING
                        LifecycleGateState.ACTIVE_SESSION -> IntegrationErrorCode.GENERATION_MISMATCH
                        LifecycleGateState.READY_FOR_SIGN_IN -> IntegrationErrorCode.GATE_CLOSED
                    },
                )
            }
            if (expectedEpoch != null && expectedEpoch != snapshot.epoch) {
                return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }
            val attemptId = signInAttemptIdGenerator.nextOrNull()
                ?: return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            authorizedSignInAttempt = AuthorizedSignInAttempt(
                id = attemptId,
                ownerIncarnation = authorityLease.incarnation,
                readyEpoch = snapshot.epoch,
                expectedRegionWireCode = expectedRegionWireCode,
                expectedGeneration = expectedGeneration,
                expectedClientId = expectedClientId,
            )
            return IntegrationResult.Success(attemptId)
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Explicitly cancels an armed sign-in attempt (e.g., cancelled or superseded 2FA).
     * If [attemptId] is provided and does not match the currently armed attempt, this is a no-op
     * returning [IntegrationErrorCode.STALE_EPOCH] so a stale cancellation cannot cancel a newer attempt.
     */
    fun cancelSignInAttempt(attemptId: SignInAttemptId? = null): IntegrationResult<Unit> {
        lifecycleLock.lock()
        try {
            if (!isAuthoritativeOwnerLocked()) {
                return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            }
            val armed = authorizedSignInAttempt
            if (attemptId != null && (armed == null || armed.id != attemptId)) {
                return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }
            authorizedSignInAttempt = null
            return IntegrationResult.Success(Unit)
        } finally {
            lifecycleLock.unlock()
        }
    }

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
                                invalidateInMemoryToCleanupPendingLocked(advanceEpoch = false)
                                IntegrationResult.Success(false)
                            } else {
                                IntegrationResult.Success(true)
                            }
                        }
                        is IntegrationResult.Failure -> {
                            invalidateInMemoryToCleanupPendingLocked(advanceEpoch = false)
                            clean
                        }
                    }
                }
            } catch (_: Throwable) {
                invalidateInMemoryToCleanupPendingLocked(advanceEpoch = false)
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
     * Requires the gate to be in [LifecycleGateState.READY_FOR_SIGN_IN], verified clean on-disk
     * state, AND a matching mandatory [attemptId] previously issued by [authorizeSignInAttempt].
     * No un-bound initial sign-in bypass is permitted. To refresh cookies on an already-active
     * session, use [updateActiveSession].
     */
    fun commitSignIn(
        attemptId: SignInAttemptId,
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
                requiredAttemptId = attemptId,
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
     * - Stale epoch or any binding mismatch is rejected fail-closed without modifying persisted
     *   state or UI epoch.
     * - Proven no-commit (`WRITE_FAILED`) preserves the prior committed record and active session.
     * - Pending coordinator/store marker, marker probe failure, or `COMMIT_UNCERTAIN` immediately
     *   invalidates the active session, advances epoch, enters `CLEANUP_PENDING`, and returns
     *   [IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN].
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
     * Serialized JNI-boundary save entrypoint deciding the exact [NativeSaveOutcome] atomically
     * under `lifecycleLock` (zero post-lock racy snapshot inspection):
     * - `READY_FOR_SIGN_IN`: requires an armed [authorizeSignInAttempt] bound to this exact
     *   `(ownerIncarnation, readyEpoch)` so a late native refresh after logout CANNOT sign in.
     * - `ACTIVE_SESSION`: runs [updateActiveSessionLocked]; distinguishes proven no-commit with
     *   unchanged active session ([NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED]) from any
     *   invalidation/quarantine ([NativeSaveOutcome.QUARANTINED_UNCERTAIN]).
     * - `CLOSED_COLD_START` / `CLEANUP_PENDING`: proven no-commit unchanged.
     */
    /**
     * Legacy 5-arg native save entrypoint (without `attemptId`):
     * - In `READY_FOR_SIGN_IN`: ALWAYS fails closed ([NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED])!
     *   Initial sign-in MUST use [saveInitialSignInForAttemptFromNativeBoundary] with a mandatory
     *   unique [SignInAttemptId] so a cancelled-before-commit attempt can never hijack a newer attempt.
     * - In `ACTIVE_SESSION`: runs [updateActiveSessionLocked] strictly on the exact authoritative
     *   session binding without changing UI epoch.
     * - In `CLOSED_COLD_START` / `CLEANUP_PENDING`: fails closed unchanged.
     */
    internal fun saveSessionFromNativeBoundary(
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        generation: Long,
        cookieHeaderUtf8: ByteArray,
        clientId: String,
    ): NativeSaveOutcome {
        if (generation < 0L) {
            return NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED
        }
        lifecycleLock.lock()
        try {
            if (!isAuthoritativeOwnerLocked()) {
                return NativeSaveOutcome.QUARANTINED_UNCERTAIN
            }
            return when (snapshot.state) {
                LifecycleGateState.ACTIVE_SESSION -> mapActiveUpdateOutcome(
                    updateActiveSessionLocked(
                        regionWireCode = regionWireCode,
                        dsidUtf8 = dsidUtf8,
                        generation = generation,
                        cookieHeaderUtf8 = cookieHeaderUtf8,
                        clientId = clientId,
                        expectedEpoch = null,
                    ),
                )
                LifecycleGateState.READY_FOR_SIGN_IN,
                LifecycleGateState.CLOSED_COLD_START,
                LifecycleGateState.CLEANUP_PENDING,
                -> NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED
            }
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Explicit attempt-bound initial sign-in save from the trusted native boundary.
     *
     * Strictly requires `READY_FOR_SIGN_IN` AND an armed attempt whose exact [SignInAttemptId],
     * `(ownerIncarnation, readyEpoch)`, and any pinned parameters match; never mutates an active
     * session and never consumes a newer superseding attempt when rejected.
     */
    internal fun saveInitialSignInForAttemptFromNativeBoundary(
        attemptId: SignInAttemptId,
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        generation: Long,
        cookieHeaderUtf8: ByteArray,
        clientId: String,
    ): NativeSaveOutcome {
        if (generation < 0L) {
            return NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED
        }
        lifecycleLock.lock()
        try {
            if (!isAuthoritativeOwnerLocked()) {
                return NativeSaveOutcome.QUARANTINED_UNCERTAIN
            }
            if (snapshot.state != LifecycleGateState.READY_FOR_SIGN_IN) {
                return NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED
            }
            return mapCommitOutcome(
                commitSignInLocked(
                    requiredAttemptId = attemptId,
                    regionWireCode = regionWireCode,
                    dsidUtf8 = dsidUtf8,
                    generation = generation,
                    cookieHeaderUtf8 = cookieHeaderUtf8,
                    clientId = clientId,
                ),
            )
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Explicit active-session cookie-refresh save from the trusted native boundary.
     *
     * Strictly requires `ACTIVE_SESSION` on the exact authoritative binding; NEVER accepted in
     * `READY_FOR_SIGN_IN` even if a new sign-in attempt for another account is currently armed.
     */
    internal fun saveActiveRefreshFromNativeBoundary(
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        generation: Long,
        cookieHeaderUtf8: ByteArray,
        clientId: String,
    ): NativeSaveOutcome {
        if (generation < 0L) {
            return NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED
        }
        lifecycleLock.lock()
        try {
            if (!isAuthoritativeOwnerLocked()) {
                return NativeSaveOutcome.QUARANTINED_UNCERTAIN
            }
            if (snapshot.state != LifecycleGateState.ACTIVE_SESSION) {
                return NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED
            }
            return mapActiveUpdateOutcome(
                updateActiveSessionLocked(
                    regionWireCode = regionWireCode,
                    dsidUtf8 = dsidUtf8,
                    generation = generation,
                    cookieHeaderUtf8 = cookieHeaderUtf8,
                    clientId = clientId,
                    expectedEpoch = null,
                ),
            )
        } finally {
            lifecycleLock.unlock()
        }
    }

    private fun mapCommitOutcome(res: IntegrationResult<ActiveSessionToken>): NativeSaveOutcome =
        when (res) {
            is IntegrationResult.Success -> NativeSaveOutcome.COMMITTED
            is IntegrationResult.Failure -> when (res.error) {
                IntegrationErrorCode.SESSION_WRITE_FAILED,
                IntegrationErrorCode.INVALID_INPUT,
                IntegrationErrorCode.GATE_CLOSED,
                IntegrationErrorCode.GENERATION_MISMATCH,
                IntegrationErrorCode.STALE_EPOCH,
                -> NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED
                else -> NativeSaveOutcome.QUARANTINED_UNCERTAIN
            }
        }

    private fun mapActiveUpdateOutcome(res: IntegrationResult<ActiveSessionToken>): NativeSaveOutcome =
        when (res) {
            is IntegrationResult.Success -> NativeSaveOutcome.COMMITTED
            is IntegrationResult.Failure -> when (res.error) {
                IntegrationErrorCode.SESSION_WRITE_FAILED,
                IntegrationErrorCode.INVALID_INPUT,
                IntegrationErrorCode.GENERATION_MISMATCH,
                IntegrationErrorCode.STALE_EPOCH,
                -> NativeSaveOutcome.PROVEN_NO_COMMIT_UNCHANGED
                else -> NativeSaveOutcome.QUARANTINED_UNCERTAIN
            }
        }

    /**
     * Serialized logout that immediately invalidates the active epoch/generation/binding and any
     * armed sign-in attempt, enters [LifecycleGateState.CLEANUP_PENDING], and durably deletes
     * session ciphertext, Keystore key, and ALL registered private cache namespaces.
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
            invalidateInMemoryToCleanupPendingLocked(advanceEpoch = true)
            return executeSerializedCleanupLocked(advanceEpochBeforeCleanup = false)
        } finally {
            lifecycleLock.unlock()
        }
    }

    /**
     * Retries durable cleanup when the gate is closed or in [LifecycleGateState.CLEANUP_PENDING].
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
     * Non-blocking authority revocation under `lifecycleLock`, followed by drain OUTSIDE
     * `lifecycleLock` so reentrant consumer callbacks never deadlock.
     *
     * Releases the single-owner scope slot ONLY once every attached cache has completely drained
     * all active readers and native writers; if any reader/writer is still running after
     * [closeDrainTimeoutMillis], handoff stays blocked (`OWNER_CONFLICT`) until the last active
     * reader/writer exits and triggers the deferred release hook.
     */
    override fun close() {
        val shouldDrain: Boolean
        lifecycleLock.lock()
        try {
            if (closed) return
            closed = true
            shouldDrain = true
            clearActiveBindingLocked()
            authorizedSignInAttempt = null
            snapshot = LifecycleGateSnapshot(
                state = LifecycleGateState.CLOSED_COLD_START,
                epoch = LifecycleEpoch(snapshot.epoch.value + 1L),
                activeGeneration = null,
                ownerIncarnation = authorityLease.incarnation,
            )
            // Phase 1 (non-blocking under lifecycleLock): revoke authority and cancel all caches.
            SingleOwnerScopeRegistry.revokeAuthority(authorityLease)
            for (cleaner in cacheCleaners) {
                try {
                    cleaner.beginRevokeAuthorityNonBlocking()
                } catch (_: Throwable) {
                    // Best-effort non-blocking cancel; authority is already revoked.
                }
            }
        } finally {
            lifecycleLock.unlock()
        }

        if (!shouldDrain) return

        // Phase 2 (OUTSIDE lifecycleLock): drain all readers & native writers before handoff!
        if (cacheCleaners.isEmpty()) {
            SingleOwnerScopeRegistry.releaseOwnerSlot(authorityLease)
            return
        }

        val pendingCleaners = AtomicInteger(cacheCleaners.size)
        val released = AtomicBoolean(false)
        val releaseOnce: () -> Unit = {
            if (released.compareAndSet(false, true)) {
                SingleOwnerScopeRegistry.releaseOwnerSlot(authorityLease)
            }
        }

        for (cleaner in cacheCleaners) {
            val drainedNow = try {
                cleaner.awaitDrainedOutsideLifecycleLock(
                    timeoutMillis = closeDrainTimeoutMillis,
                    onLaterDrained = {
                        if (pendingCleaners.decrementAndGet() == 0) {
                            releaseOnce()
                        }
                    },
                )
            } catch (_: Throwable) {
                false
            }
            if (drainedNow) {
                if (pendingCleaners.decrementAndGet() == 0) {
                    releaseOnce()
                }
            }
        }
    }

    /**
     * Enters in-memory `CLEANUP_PENDING` quarantine when an unexpected `Throwable` occurs on
     * the native JNI save boundary. Never runs destructive disk ops outside OS process lock.
     */
    internal fun markUncertainFromNativeBoundary() {
        lifecycleLock.lock()
        try {
            if (isAuthoritativeOwnerLocked()) {
                invalidateInMemoryToCleanupPendingLocked(advanceEpoch = true)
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
            invalidateInMemoryToCleanupPendingLocked(advanceEpoch = true)
            var durablyMarked = false
            return try {
                fileOps.withProcessLock(lockFile) {
                    armCoordinatorMarkerDurableLocked()
                    when (sessionBridge.markCleanupPending()) {
                        is SessionStoreResult.Success -> {
                            durablyMarked = true
                            IntegrationResult.Success(Unit)
                        }
                        is SessionStoreResult.Failure ->
                            IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
                    }
                }
            } catch (_: Throwable) {
                if (durablyMarked) {
                    IntegrationResult.Success(Unit)
                } else {
                    // Process lock failed or I/O error: stay in-memory CLEANUP_PENDING without un-locked ops.
                    IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
                }
            }
        } finally {
            lifecycleLock.unlock()
        }
    }

    private fun commitSignInLocked(
        requiredAttemptId: SignInAttemptId,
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

        val armed = authorizedSignInAttempt
        if (armed == null ||
            armed.id != requiredAttemptId ||
            armed.ownerIncarnation != authorityLease.incarnation ||
            armed.readyEpoch != snapshot.epoch
        ) {
            return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
        }
        if (armed.expectedRegionWireCode != null && armed.expectedRegionWireCode != regionWireCode) {
            return IntegrationResult.Failure(IntegrationErrorCode.GENERATION_MISMATCH)
        }
        if (armed.expectedGeneration != null && armed.expectedGeneration != generation) {
            return IntegrationResult.Failure(IntegrationErrorCode.GENERATION_MISMATCH)
        }
        if (armed.expectedClientId != null && armed.expectedClientId != clientId) {
            return IntegrationResult.Failure(IntegrationErrorCode.GENERATION_MISMATCH)
        }
        // Reject any generation already retired within this coordinator incarnation.
        if (retiredSessionGenerations.contains(generation)) {
            return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
        }

        var commitDurablyConfirmed = false
        var committedToken: ActiveSessionToken? = null
        return try {
            fileOps.withProcessLock(lockFile) {
                val clean = verifyAllCleanOnDiskLocked()
                when (clean) {
                    is IntegrationResult.Failure -> {
                        enterUncertainCommitQuarantineUnderProcessLockLocked()
                        return@withProcessLock IntegrationResult.Failure(
                            IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN,
                        )
                    }
                    is IntegrationResult.Success -> {
                        if (!clean.value) {
                            invalidateInMemoryToCleanupPendingLocked(advanceEpoch = true)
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
                        authorizedSignInAttempt = null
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
                        val token = ActiveSessionToken(nextEpoch, gen, authorityLease.incarnation)
                        committedToken = token
                        commitDurablyConfirmed = true
                        IntegrationResult.Success(token)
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
                                enterUncertainCommitQuarantineUnderProcessLockLocked()
                                IntegrationResult.Failure(
                                    IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN,
                                )
                            }
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            val token = committedToken
            if (commitDurablyConfirmed && token != null) {
                IntegrationResult.Success(token)
            } else {
                // Outside OS process lock (e.g. lock acquisition failed): in-memory invalidation ONLY,
                // zero destructive disk/cache ops outside OS lock!
                invalidateInMemoryToCleanupPendingLocked(advanceEpoch = true)
                IntegrationResult.Failure(IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN)
            }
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

        var updateDurablyConfirmed = false
        var confirmedToken: ActiveSessionToken? = null
        return try {
            fileOps.withProcessLock(lockFile) {
                // Any pending coordinator/store marker or marker read error invalidates the active
                // session and enters CLEANUP_PENDING -> MUST return SESSION_COMMIT_UNCERTAIN (never WRITE_FAILED!).
                val markerPresent = try {
                    isCoordinatorMarkerPresentLocked()
                } catch (_: Throwable) {
                    enterUncertainCommitQuarantineUnderProcessLockLocked()
                    return@withProcessLock IntegrationResult.Failure(
                        IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN,
                    )
                }
                if (markerPresent) {
                    enterUncertainCommitQuarantineUnderProcessLockLocked()
                    return@withProcessLock IntegrationResult.Failure(
                        IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN,
                    )
                }
                when (val storePending = sessionBridge.isCleanupPending()) {
                    is SessionStoreResult.Failure -> {
                        enterUncertainCommitQuarantineUnderProcessLockLocked()
                        return@withProcessLock IntegrationResult.Failure(
                            IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN,
                        )
                    }
                    is SessionStoreResult.Success -> {
                        if (storePending.value) {
                            enterUncertainCommitQuarantineUnderProcessLockLocked()
                            return@withProcessLock IntegrationResult.Failure(
                                IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN,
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
                        val token = ActiveSessionToken(
                            epoch = snapshot.epoch,
                            generation = binding.generation,
                            ownerIncarnation = authorityLease.incarnation,
                        )
                        confirmedToken = token
                        updateDurablyConfirmed = true
                        IntegrationResult.Success(token)
                    }
                    is SessionStoreResult.Failure -> {
                        when (saved.error) {
                            SessionStoreError.WRITE_FAILED -> {
                                // Proven no-commit: prior committed cookies & active session stay intact.
                                IntegrationResult.Failure(IntegrationErrorCode.SESSION_WRITE_FAILED)
                            }
                            SessionStoreError.COMMIT_UNCERTAIN,
                            SessionStoreError.CLEANUP_FAILED,
                            SessionStoreError.READ_FAILED,
                            -> {
                                enterUncertainCommitQuarantineUnderProcessLockLocked()
                                IntegrationResult.Failure(
                                    IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN,
                                )
                            }
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            val token = confirmedToken
            if (updateDurablyConfirmed && token != null) {
                IntegrationResult.Success(token)
            } else {
                // Outside OS process lock: in-memory invalidation ONLY, no un-locked destructive ops!
                invalidateInMemoryToCleanupPendingLocked(advanceEpoch = true)
                IntegrationResult.Failure(IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN)
            }
        }
    }

    private fun executeSerializedCleanupLocked(
        advanceEpochBeforeCleanup: Boolean = true,
    ): IntegrationResult<LifecycleEpoch> {
        if (!isAuthoritativeOwnerLocked()) {
            return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
        }
        if (advanceEpochBeforeCleanup || snapshot.state != LifecycleGateState.CLEANUP_PENDING) {
            invalidateInMemoryToCleanupPendingLocked(advanceEpoch = advanceEpochBeforeCleanup)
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
                    bestEffortDeleteAllCachesUnderProcessLockLocked()
                    return@withProcessLock IntegrationResult.Failure(
                        IntegrationErrorCode.CLEANUP_FAILED,
                    )
                }

                // Step 2b: Cancel and prove drain of all in-flight native writers BEFORE wiping
                // namespaces and declaring READY_FOR_SIGN_IN. If any old native writer has not
                // exited, remain in CLEANUP_PENDING so retryCleanup can finish once it exits.
                for (cleaner in cacheCleaners) {
                    val writersDrained = cleaner.cancelAndAwaitNativeWritersDrained(
                        timeoutMillis = closeDrainTimeoutMillis,
                    )
                    if (!writersDrained) {
                        return@withProcessLock IntegrationResult.Failure(
                            IntegrationErrorCode.CLEANUP_FAILED,
                        )
                    }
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
                authorizedSignInAttempt = null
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
                // Outside OS process lock: in-memory invalidation ONLY, zero un-locked disk ops!
                invalidateInMemoryToCleanupPendingLocked(advanceEpoch = false)
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
            }
        }
    }

    private fun isAuthoritativeOwnerLocked(): Boolean =
        !closed && authorityLease.isAuthoritative()

    private fun clearActiveBindingLocked() {
        val current = activeBinding
        if (current != null) {
            retiredSessionGenerations.add(current.generation.value)
            current.wipe()
            activeBinding = null
        }
    }

    /**
     * In-memory invalidation ONLY (safe to call even when OS process lock could not be acquired).
     * Never performs durable marker writes or destructive cache deletions.
     */
    private fun invalidateInMemoryToCleanupPendingLocked(advanceEpoch: Boolean) {
        clearActiveBindingLocked()
        authorizedSignInAttempt = null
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

    /**
     * Durable quarantine executed STRICTLY while holding BOTH `lifecycleLock` AND the OS
     * `FileLock` inside `fileOps.withProcessLock(lockFile)`.
     */
    private fun enterUncertainCommitQuarantineUnderProcessLockLocked() {
        invalidateInMemoryToCleanupPendingLocked(advanceEpoch = true)
        try {
            fileOps.writeQuarantineMarkerBestEffort(
                dir = stateDir,
                targetFile = coordinatorMarkerFile,
                tempFile = createCoordinatorTempFile(),
                bytes = COORDINATOR_MARKER_PAYLOAD,
            )
        } catch (_: Throwable) {
            // In-memory CLEANUP_PENDING state still blocks sign-in.
        }
        bestEffortDeleteAllCachesUnderProcessLockLocked()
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

    private fun bestEffortDeleteAllCachesUnderProcessLockLocked() {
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
        internal const val DEFAULT_CLOSE_DRAIN_TIMEOUT_MILLIS: Long = 2_000L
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
            closeDrainTimeoutMillis: Long = DEFAULT_CLOSE_DRAIN_TIMEOUT_MILLIS,
            signInAttemptIdGenerator: MonotonicSignInAttemptIdGenerator =
                SingleOwnerScopeRegistry.signInAttemptIdGenerator(),
        ): IntegrationResult<ColdStartSessionCoordinator> {
            val ownerKey = SingleOwnerScopeRegistry.canonicalScopeKey(stateDir, storeScope)
            val incarnation = SingleOwnerScopeRegistry.nextIncarnation()
            val lease = SingleOwnerScopeRegistry.tryAcquire(ownerKey, incarnation)
                ?: return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            return try {
                IntegrationResult.Success(
                ColdStartSessionCoordinator(
                    sessionBridge = sessionBridge,
                    cacheCleaners = cacheCleaners.toList(),
                    stateDir = stateDir,
                    lockFile = lockFile,
                    fileOps = fileOps,
                    authorityLease = lease,
                    closeDrainTimeoutMillis = closeDrainTimeoutMillis,
                    signInAttemptIdGenerator = signInAttemptIdGenerator,
                ),
            )
            } catch (failure: Throwable) {
                // Construction never starts I/O or workers. If it fails after acquisition,
                // revoke and release the exact just-acquired incarnation.
                SingleOwnerScopeRegistry.revokeAuthority(lease)
                SingleOwnerScopeRegistry.releaseOwnerSlot(lease)
                throw failure
            }
        }
    }
}
