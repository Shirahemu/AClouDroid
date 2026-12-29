package app.acloudroid.suite.drive.data

import app.acloudroid.suite.drive.model.DriveCleanupOutcome
import app.acloudroid.suite.drive.model.DriveCursor
import app.acloudroid.suite.drive.model.DriveDebugScenario
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveFolderId
import app.acloudroid.suite.drive.model.DriveItem
import app.acloudroid.suite.drive.model.DrivePage
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.model.DriveStartupStorageState

sealed interface DriveAuthStepResult {
    data class TwoFactorChallenge(val region: DriveRegion) : DriveAuthStepResult

    data class Authenticated(
        val region: DriveRegion,
        val displayLabel: String?,
        val isSyntheticFixture: Boolean,
    ) : DriveAuthStepResult

    data class Failure(val errorCode: DriveErrorCode) : DriveAuthStepResult
}

sealed interface DriveFolderLoadResult {
    data object Disconnected : DriveFolderLoadResult

    data class Success(val page: DrivePage) : DriveFolderLoadResult

    data object Empty : DriveFolderLoadResult

    data class Offline(val cachedItems: List<DriveItem> = emptyList()) : DriveFolderLoadResult

    data class Failure(val errorCode: DriveErrorCode) : DriveFolderLoadResult
}

sealed interface DrivePreviewLoadResult {
    data class SafeImageReady(val cacheKey: String) : DrivePreviewLoadResult

    data class SafePlainTextReady(
        val cacheKey: String,
        val truncated: Boolean = false,
    ) : DrivePreviewLoadResult

    data object Unsupported : DrivePreviewLoadResult

    data class Failure(val errorCode: DriveErrorCode) : DrivePreviewLoadResult
}

/**
 * Typed read-only port between the Drive UI shell and its active backend implementation.
 *
 * - `offlineDebug` binds [PlatformDriveBackendFactory] to deterministic local synthetic fixtures.
 * - `offlineRelease` binds [PlatformDriveBackendFactory] to a strictly disconnected backend with
 *   zero synthetic fixtures and zero fake login.
 * - `liveDebug` and `liveRelease` remain fail-closed and disabled until the audited Rust/JNI
 *   Drive facade is integrated in D4.
 * - Cold start never auto-restores an authenticated session; UI never owns credential persistence.
 */
interface DriveBackendGateway {
    val isDebugFixtureBackend: Boolean

    val isSignInSupported: Boolean
        get() = isDebugFixtureBackend

    fun setDebugScenario(scenario: DriveDebugScenario) {}

    fun inspectStartupStorageState(): DriveStartupStorageState = DriveStartupStorageState.Clean

    fun clearPreviousSessionArtifacts(): DriveCleanupOutcome = DriveCleanupOutcome.ConfirmedClean

    suspend fun retryPreviousSessionCleanup(): DriveCleanupOutcome = clearPreviousSessionArtifacts()

    suspend fun beginSignIn(
        region: DriveRegion,
        accountIdentifier: String,
        password: String,
    ): DriveAuthStepResult

    suspend fun submitTwoFactorCode(
        region: DriveRegion,
        code: String,
    ): DriveAuthStepResult

    suspend fun signOut()

    suspend fun loadFolderPage(
        region: DriveRegion,
        folderId: DriveFolderId,
        cursor: DriveCursor? = null,
        onProgress: (Float?) -> Unit = {},
    ): DriveFolderLoadResult

    suspend fun loadSafePreview(
        region: DriveRegion,
        item: DriveItem,
    ): DrivePreviewLoadResult
}
