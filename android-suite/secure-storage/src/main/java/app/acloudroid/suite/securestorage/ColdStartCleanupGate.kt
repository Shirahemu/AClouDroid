package app.acloudroid.suite.securestorage

/**
 * Temporary first-APK integration policy gate for cold start.
 *
 * In the first APK release, cold start does **not** restore a previously persisted session.
 * Before any new sign-in is permitted, callers invoke [prepareForFreshSignIn] to perform
 * verified durable cleanup of any prior ciphertext, intent/staging files, and Keystore key.
 *
 * If cleanup cannot be durably confirmed, the store remains blocked in `CleanupPending`,
 * [isSignInAllowed] returns `Success(false)` (or `Failure(READ_FAILED)`), and sign-in must
 * remain disabled until [retryCleanup] returns `Success(Unit)`.
 *
 * This class provides storage-layer gating only and does not implement UI or JNI wiring.
 */
class ColdStartCleanupGate(
    private val store: SessionStore,
) {
    /**
     * Enforces verified cleanup of any prior persisted session artifacts and Keystore key
     * on cold start before allowing a new sign-in.
     */
    fun prepareForFreshSignIn(): SessionStoreResult<Unit> {
        val marked = store.markCleanupPending()
        if (marked is SessionStoreResult.Failure) {
            return marked
        }
        return store.completeCleanup()
    }

    /**
     * Retries completing a pending cold-start cleanup.
     */
    fun retryCleanup(): SessionStoreResult<Unit> = store.completeCleanup()

    /**
     * Returns `Success(true)` only when no cleanup or commit-intent marker is pending.
     */
    fun isSignInAllowed(): SessionStoreResult<Boolean> =
        when (val pending = store.isCleanupPending()) {
            is SessionStoreResult.Success -> SessionStoreResult.Success(!pending.value)
            is SessionStoreResult.Failure -> pending
        }
}
