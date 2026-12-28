package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.storage.PhotosSandboxCache

/**
 * Release backend factory.
 *
 * Always binds the strictly disconnected shell backend until the audited native Rust Photos
 * service is integrated in a later PR. Contains zero synthetic fixtures and forbids fake login.
 */
object PlatformPhotosBackendFactory {
    fun create(cache: PhotosSandboxCache): PhotosBackendGateway = DisconnectedReleasePhotosBackend
}

private data object DisconnectedReleasePhotosBackend : PhotosBackendGateway {
    override val isDebugFixtureBackend: Boolean = false

    override suspend fun beginSignIn(
        region: PhotosRegion,
        accountIdentifier: String,
        password: String,
    ): PhotosAuthStepResult = PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)

    override suspend fun submitTwoFactorCode(
        region: PhotosRegion,
        code: String,
    ): PhotosAuthStepResult = PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)

    override suspend fun signOut() {
        // Disconnected shell holds no remote session state.
    }

    override suspend fun loadLibrary(
        region: PhotosRegion,
        onProgress: (Float?) -> Unit,
    ): PhotosLibraryLoadResult = PhotosLibraryLoadResult.Disconnected
}
