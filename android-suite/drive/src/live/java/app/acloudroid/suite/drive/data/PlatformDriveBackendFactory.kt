package app.acloudroid.suite.drive.data

import app.acloudroid.suite.drive.model.DriveCursor
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveFolderId
import app.acloudroid.suite.drive.model.DriveItem
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.storage.DriveSandboxCache

/**
 * `liveDebug` and `liveRelease` backend factory for Stage 2 D2 shell.
 *
 * Remains strictly fail-closed and disabled until the audited Rust Drive facade and JNI bridge
 * are integrated and verified in D4. Contains zero synthetic fixtures and zero network transport.
 */
object PlatformDriveBackendFactory {
    const val isSyntheticFixtureBuild: Boolean = false

    fun create(cache: DriveSandboxCache, context: android.content.Context? = null): DriveBackendGateway = UnwiredLiveDriveBackend
}

private data object UnwiredLiveDriveBackend : DriveBackendGateway {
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
        // Unwired live shell holds no remote session state.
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
