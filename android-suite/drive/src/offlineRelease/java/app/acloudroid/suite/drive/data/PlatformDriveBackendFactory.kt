package app.acloudroid.suite.drive.data

import app.acloudroid.suite.drive.model.DriveCursor
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveFolderId
import app.acloudroid.suite.drive.model.DriveItem
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.storage.DriveSandboxCache

/**
 * `offlineRelease` backend factory.
 *
 * Strictly disconnected with zero synthetic fixtures, zero fake login, and zero network access.
 */
object PlatformDriveBackendFactory {
    const val isSyntheticFixtureBuild: Boolean = false

    fun create(cache: DriveSandboxCache, context: android.content.Context? = null): DriveBackendGateway = DisconnectedReleaseDriveBackend
}

private data object DisconnectedReleaseDriveBackend : DriveBackendGateway {
    override val isDebugFixtureBackend: Boolean = false

    override val isSignInSupported: Boolean = false

    override suspend fun beginSignIn(
        region: DriveRegion,
        accountIdentifier: String,
        password: String,
    ): DriveAuthStepResult = DriveAuthStepResult.Failure(DriveErrorCode.BackendUnavailable)

    override suspend fun submitTwoFactorCode(
        region: DriveRegion,
        code: String,
    ): DriveAuthStepResult = DriveAuthStepResult.Failure(DriveErrorCode.BackendUnavailable)

    override suspend fun signOut() {
        // Disconnected offline release holds no remote session state.
    }

    override suspend fun loadFolderPage(
        region: DriveRegion,
        folderId: DriveFolderId,
        cursor: DriveCursor?,
        onProgress: (Float?) -> Unit,
    ): DriveFolderLoadResult = DriveFolderLoadResult.Disconnected

    override suspend fun loadSafePreview(
        region: DriveRegion,
        item: DriveItem,
    ): DrivePreviewLoadResult = DrivePreviewLoadResult.Failure(DriveErrorCode.BackendUnavailable)
}
