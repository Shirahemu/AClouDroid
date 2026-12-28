package app.acloudroid.suite.securestorage

/**
 * Temporary first-APK integration policy gate for cold start.
 *
 * In the first APK release, cold start does **not** restore a previously persisted session.
 * This gate starts **closed** ([isSignInAllowed] returns `Success(false)` even if ciphertext
 * exists on disk without a cleanup/intent marker) and opens **only** after a verified full
 * durable cleanup succeeds via [prepareForFreshSignIn] or [retryCleanup].
 *
 * All gate operations (`prepareForFreshSignIn`, `retryCleanup`, `isSignInAllowed`) are
 * serialized under an internal lock; any cleanup failure or subsequent pending marker leaves
 * the gate closed. This class provides storage-layer gating only and does not implement UI
 * or JNI wiring.
 */
class ColdStartCleanupGate(
    private val store: SessionStore,
) {
    private val gateLock = Any()
    private var verifiedClean: Boolean = false

    /**
     * Enforces verified durable cleanup of any prior persisted session artifacts and Keystore
     * key on cold start before allowing a new sign-in.
     *
     * Keeps the gate closed on any failure.
     */
    fun prepareForFreshSignIn(): SessionStoreResult<Unit> = synchronized(gateLock) {
        verifiedClean = false
        val marked = store.markCleanupPending()
        if (marked is SessionStoreResult.Failure) {
            return marked
        }
        val completed = store.completeCleanup()
        if (completed is SessionStoreResult.Success) {
            verifiedClean = true
        }
        completed
    }

    /**
     * Retries completing full durable cleanup of any remaining session ciphertext, intent/staging
     * files, cleanup marker, and Keystore key alias.
     *
     * Keeps the gate closed on any failure.
     */
    fun retryCleanup(): SessionStoreResult<Unit> = synchronized(gateLock) {
        verifiedClean = false
        val completed = store.completeCleanup()
        if (completed is SessionStoreResult.Success) {
            verifiedClean = true
        }
        completed
    }

    /**
     * Returns `Success(true)` **only** after this gate has completed a verified full cleanup
     * AND the store currently reports no pending cleanup/intent marker.
     *
     * Starts closed (`Success(false)`) on every newly constructed gate instance so callers
     * cannot bypass cold-start cleanup by relying on UI call ordering.
     */
    fun isSignInAllowed(): SessionStoreResult<Boolean> = synchronized(gateLock) {
        if (!verifiedClean) {
            return SessionStoreResult.Success(false)
        }
        when (val pending = store.isCleanupPending()) {
            is SessionStoreResult.Success -> {
                if (pending.value) {
                    verifiedClean = false
                    SessionStoreResult.Success(false)
                } else {
                    SessionStoreResult.Success(true)
                }
            }
            is SessionStoreResult.Failure -> {
                verifiedClean = false
                pending
            }
        }
    }
}
