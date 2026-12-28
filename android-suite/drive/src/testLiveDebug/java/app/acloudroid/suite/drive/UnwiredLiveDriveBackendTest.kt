package app.acloudroid.suite.drive

import app.acloudroid.suite.drive.data.DriveAuthStepResult
import app.acloudroid.suite.drive.data.DriveFolderLoadResult
import app.acloudroid.suite.drive.data.DrivePreviewLoadResult
import app.acloudroid.suite.drive.data.PlatformDriveBackendFactory
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveItem
import app.acloudroid.suite.drive.model.DriveItemKind
import app.acloudroid.suite.drive.model.DriveNodeId
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.model.DriveUiState
import app.acloudroid.suite.drive.storage.DriveSandboxCache
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Test

class UnwiredLiveDriveBackendTest {

    private lateinit var tempDir: File
    private lateinit var cache: DriveSandboxCache

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("drive-live-debug-test").toFile()
        cache = DriveSandboxCache(tempDir)
    }

    @After
    fun tearDown() {
        tempDir.walkBottomUp().forEach {
            it.setWritable(true, true)
            it.delete()
        }
    }

    @Test
    fun liveDebugUnwiredShellRemainsFailClosedWithSignInAndCacheWritesDisabled() = runBlocking {
        assertFalse(PlatformDriveBackendFactory.isSyntheticFixtureBuild)
        val variantCache = DriveSandboxCache(
            cacheRootDir = tempDir,
            allowSyntheticWrites = PlatformDriveBackendFactory.isSyntheticFixtureBuild,
        )
        val writeResult = runCatching {
            variantCache.putReadOnly("live_should_fail", "no-writes".toByteArray())
        }
        assertEquals(IllegalStateException::class.java, writeResult.exceptionOrNull()?.javaClass)

        val backend = PlatformDriveBackendFactory.create(variantCache)
        assertFalse(backend.isDebugFixtureBackend)
        assertFalse(backend.isSignInSupported)

        assertEquals(
            DriveAuthStepResult.Failure(DriveErrorCode.BackendUnavailable),
            backend.beginSignIn(DriveRegion.Global, "syn-demo", "syn-pass"),
        )
        assertEquals(
            DriveAuthStepResult.Failure(DriveErrorCode.BackendUnavailable),
            backend.submitTwoFactorCode(DriveRegion.Global, "123456"),
        )
        assertEquals(
            DriveFolderLoadResult.Disconnected,
            backend.loadFolderPage(DriveRegion.Global, DriveUiState.ROOT_FOLDER_ID),
        )
        assertEquals(
            DrivePreviewLoadResult.Failure(DriveErrorCode.BackendUnavailable),
            backend.loadSafePreview(
                DriveRegion.Global,
                DriveItem(
                    id = DriveNodeId("syn-item"),
                    parentId = DriveUiState.ROOT_FOLDER_ID,
                    kind = DriveItemKind.File,
                    displayName = "Test.txt",
                ),
            ),
        )
    }
}
