package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosRegion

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
 * - Native Rust JNI / live service transport will replace the release binding in a later PR.
 */
interface PhotosBackendGateway {
    val isDebugFixtureBackend: Boolean

    fun setDebugScenario(scenario: PhotosDebugScenario) {}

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
