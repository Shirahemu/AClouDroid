package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.model.PhotosAuthAttemptHandle
import app.acloudroid.suite.photos.model.PhotosCleanupOutcome
import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.model.PhotosStartupStorageState

sealed interface PhotosAuthStepResult {
    data class TwoFactorChallenge(
        val region: PhotosRegion,
        val attemptHandle: PhotosAuthAttemptHandle,
    ) : PhotosAuthStepResult

    data class Authenticated(
        val region: PhotosRegion,
        val ownerId: String,
        val generation: Long,
        val displayLabel: String?,
        val isSyntheticFixture: Boolean,
    ) : PhotosAuthStepResult

    /**
     * Explicit commit-after-cancel outcome mirroring `BridgeResult.CommittedAfterCancel`.
     * The backend crossed the irreversible commit point while cancellation raced; the controller
     * MUST either adopt this session or explicitly clear/logout it (never silently discard).
     */
    data class CommittedAfterCancel(
        val region: PhotosRegion,
        val ownerId: String,
        val generation: Long,
        val displayLabel: String?,
        val isSyntheticFixture: Boolean,
    ) : PhotosAuthStepResult

    /**
     * Storage/session persistence outcome is uncertain (`COMMIT_UNCERTAIN` / `CLEANUP_PENDING`).
     * Caller must fail closed into [app.acloudroid.suite.photos.model.PhotosSessionState.CleanupPending]
     * and block sign-in/data access until cleanup is confirmed.
     */
    data object CommitUncertain : PhotosAuthStepResult

    data class Failure(val errorCode: PhotosErrorCode) : PhotosAuthStepResult
}

sealed interface PhotosLibraryLoadResult {
    data object Disconnected : PhotosLibraryLoadResult
    data class Success(
        val ownerId: String,
        val generation: Long,
        val snapshot: PhotosLibrarySnapshot,
    ) : PhotosLibraryLoadResult

    data object Empty : PhotosLibraryLoadResult
    data class Offline(
        val ownerId: String,
        val generation: Long,
        val cachedSnapshot: PhotosLibrarySnapshot?,
    ) : PhotosLibraryLoadResult

    data object SessionExpired : PhotosLibraryLoadResult
    data object StaleGeneration : PhotosLibraryLoadResult
    data object CommitUncertain : PhotosLibraryLoadResult
    data class Failure(val errorCode: PhotosErrorCode) : PhotosLibraryLoadResult
}

/**
 * Narrow boundary between the Photos UI shell and its active backend implementation.
 *
 * Flavor & variant contract:
 * - `offlineDebug`: binds [SyntheticDebugPhotosBackend] with local synthetic fixtures only.
 * - `offlineRelease`: strictly disconnected shell with zero synthetic fixtures, zero `INTERNET`,
 *   and zero fake login.
 * - `live` (`liveDebug` / `liveRelease`): binds [PhotosIntegrationBridgeAdapter] backed by narrow
 *   [PhotosNativeBridgePort] and [PhotosSessionCleanupPort] interfaces aligned with the draft
 *   `JniBridgeClient` contract. Until the JNI and Secure Storage agents finalize and pass the
 *   integration gate, these ports remain unwired and fail closed with zero live Apple requests.
 */
interface PhotosBackendGateway {
    /** True when the active backend is wired to accept sign-in (synthetic debug or passed live gate). */
    val isSignInSupported: Boolean

    /** True only for the `offlineDebug` synthetic fixture backend. */
    val isDebugFixtureBackend: Boolean

    fun setDebugScenario(scenario: PhotosDebugScenario) {}

    /** Called off the UI thread when owning Activity is destroyed. */
    fun dispose() {}

    /**
     * Reports whether previous session storage (ciphertext/key artifacts managed outside UI) is
     * verified clean, requires cleanup, or is uncertain on cold start. Must be invoked off UI thread.
     */
    fun inspectStartupStorageState(): PhotosStartupStorageState = PhotosStartupStorageState.Clean

    /**
     * Attempts to clear any previous session artifacts (ciphertext/key material managed outside UI)
     * and returns whether cleanup is confirmed clean, failed, or uncertain. Must be invoked off UI thread.
     */
    fun clearPreviousSessionArtifacts(): PhotosCleanupOutcome = PhotosCleanupOutcome.ConfirmedClean

    suspend fun beginSignIn(
        region: PhotosRegion,
        accountIdentifier: String,
        password: String,
    ): PhotosAuthStepResult

    suspend fun submitTwoFactorCode(
        region: PhotosRegion,
        attemptHandle: PhotosAuthAttemptHandle,
        code: String,
    ): PhotosAuthStepResult

    /**
     * Cancels a pending auth attempt (including a pending 2FA challenge) if it has not yet
     * crossed the irreversible commit point.
     */
    suspend fun cancelSignIn(attemptHandle: PhotosAuthAttemptHandle?) {}

    /**
     * Tears down the active backend session for `(expectedOwnerId, expectedGeneration)` (or any
     * active session when null).
     */
    suspend fun signOut(
        expectedOwnerId: String? = null,
        expectedGeneration: Long? = null,
    )

    suspend fun loadLibrary(
        region: PhotosRegion,
        expectedOwnerId: String,
        expectedGeneration: Long,
        onProgress: (Float?) -> Unit = {},
    ): PhotosLibraryLoadResult
}
