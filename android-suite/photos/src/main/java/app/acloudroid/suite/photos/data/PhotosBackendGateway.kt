package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.model.PhotosCleanupOutcome
import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.model.PhotosStartupStorageState

sealed interface PhotosAuthStepResult {
    data class TwoFactorChallenge(val region: PhotosRegion) : PhotosAuthStepResult
    data class Authenticated(
        val region: PhotosRegion,
        val displayLabel: String?,
        val isSyntheticFixture: Boolean,
    ) : PhotosAuthStepResult

    data class Failure(val errorCode: PhotosErrorCode) : PhotosAuthStepResult
}

sealed interface PhotosLibraryLoadResult {
    data object Disconnected : PhotosLibraryLoadResult
    data class Success(val snapshot: PhotosLibrarySnapshot) : PhotosLibraryLoadResult
    data object Empty : PhotosLibraryLoadResult
    data class Offline(val cachedSnapshot: PhotosLibrarySnapshot?) : PhotosLibraryLoadResult
    data class Failure(val errorCode: PhotosErrorCode) : PhotosLibraryLoadResult
}

/**
 * Boundary between the Photos UI shell and its active backend implementation.
 *
 * - Release builds bind [PlatformPhotosBackendFactory] to a strictly disconnected implementation
 *   with zero synthetic fixtures and zero fake login.
 * - Debug/test builds bind [PlatformPhotosBackendFactory] to local synthetic fixtures only.
 * - Native Rust JNI / Keystore session-storage adapters will plug in behind this boundary in a
 *   later PR; the UI module never implements Keystore directly.
 * - Temporary first-test-APK policy: cold start never auto-restores an Apple session; previous
 *   ciphertext/key/cache cleanup must be confirmed before a new explicit sign-in is permitted.
 */
interface PhotosBackendGateway {
    val isDebugFixtureBackend: Boolean

    fun setDebugScenario(scenario: PhotosDebugScenario) {}

    /**
     * Reports whether previous session storage (ciphertext/key artifacts managed outside UI) is
     * verified clean, requires cleanup, or is uncertain on cold start.
     */
    fun inspectStartupStorageState(): PhotosStartupStorageState = PhotosStartupStorageState.Clean

    /**
     * Attempts to clear any previous session artifacts (ciphertext/key material managed outside UI)
     * and returns whether cleanup is confirmed clean, failed, or uncertain.
     */
    fun clearPreviousSessionArtifacts(): PhotosCleanupOutcome = PhotosCleanupOutcome.ConfirmedClean

    suspend fun beginSignIn(
        region: PhotosRegion,
        accountIdentifier: String,
        password: String,
    ): PhotosAuthStepResult

    suspend fun submitTwoFactorCode(
        region: PhotosRegion,
        code: String,
    ): PhotosAuthStepResult

    suspend fun signOut()

    suspend fun loadLibrary(
        region: PhotosRegion,
        onProgress: (Float?) -> Unit = {},
    ): PhotosLibraryLoadResult
}
