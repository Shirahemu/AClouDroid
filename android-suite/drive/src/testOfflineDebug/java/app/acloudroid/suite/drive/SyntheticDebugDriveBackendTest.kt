package app.acloudroid.suite.drive

import app.acloudroid.suite.drive.data.DriveAuthStepResult
import app.acloudroid.suite.drive.data.DriveFolderLoadResult
import app.acloudroid.suite.drive.data.DrivePreviewLoadResult
import app.acloudroid.suite.drive.data.PlatformDriveBackendFactory
import app.acloudroid.suite.drive.data.SyntheticDebugDriveBackend
import app.acloudroid.suite.drive.model.DriveDebugScenario
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.model.DriveUiState
import app.acloudroid.suite.drive.storage.DriveSandboxCache
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class SyntheticDebugDriveBackendTest {

    private lateinit var tempDir: File
    private lateinit var cache: DriveSandboxCache

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("drive-offline-debug-test").toFile()
        cache = DriveSandboxCache(
            cacheRootDir = tempDir,
            allowSyntheticWrites = PlatformDriveBackendFactory.isSyntheticFixtureBuild,
        )
    }

    @After
    fun tearDown() {
        tempDir.walkBottomUp().forEach {
            it.setWritable(true, true)
            it.delete()
        }
    }

    @Test
    fun offlineDebugFactoryReturnsSyntheticBackendWithNestedFoldersPaginationAndSafePreviews() = runBlocking {
        val factoryBackend = PlatformDriveBackendFactory.create(cache)
        assertTrue(factoryBackend.isDebugFixtureBackend)
        assertTrue(factoryBackend.isSignInSupported)

        val backend = SyntheticDebugDriveBackend(cache, stepDelayMs = 0L, slowStepDelayMs = 0L)
        val step1 = backend.beginSignIn(DriveRegion.Global, "syn-demo", "syn-pass")
        assertTrue(step1 is DriveAuthStepResult.TwoFactorChallenge)

        val bad2fa = backend.submitTwoFactorCode(DriveRegion.Global, "000000")
        assertEquals(DriveAuthStepResult.Failure(DriveErrorCode.InvalidTwoFactorCode), bad2fa)

        val ok2fa = backend.submitTwoFactorCode(
            DriveRegion.Global,
            SyntheticDebugDriveBackend.SYNTHETIC_TWO_FACTOR_CODE,
        )
        assertTrue(ok2fa is DriveAuthStepResult.Authenticated)

        // Root page 1 + page 2 via cursor.
        val page1 = backend.loadFolderPage(DriveRegion.Global, DriveUiState.ROOT_FOLDER_ID)
            as DriveFolderLoadResult.Success
        assertEquals(5, page1.page.items.size)
        assertNotNull(page1.page.nextCursor)

        val page2 = backend.loadFolderPage(
            DriveRegion.Global,
            DriveUiState.ROOT_FOLDER_ID,
            cursor = page1.page.nextCursor,
        ) as DriveFolderLoadResult.Success
        assertEquals(2, page2.page.items.size)
        assertNull(page2.page.nextCursor)

        // Safe plain-text and PNG previews cache bounded bytes; HTML/ZIP stay Unsupported.
        val markdownItem = page1.page.items.first { it.id.value == SyntheticDebugDriveBackend.FILE_README_ID }
        val textPreview = backend.loadSafePreview(DriveRegion.Global, markdownItem)
        assertTrue(textPreview is DrivePreviewLoadResult.SafePlainTextReady)
        assertTrue(cache.contains(markdownItem.cacheKey!!))

        val pngItem = page1.page.items.first { it.id.value == SyntheticDebugDriveBackend.FILE_DIAGRAM_ID }
        val imagePreview = backend.loadSafePreview(DriveRegion.Global, pngItem)
        assertTrue(imagePreview is DrivePreviewLoadResult.SafeImageReady)
        val pngBytes = cache.openReadOnlyBytes(pngItem.cacheKey!!)!!
        // Verify PNG magic signature.
        assertEquals(0x89.toByte(), pngBytes[0])
        assertEquals(0x50.toByte(), pngBytes[1])
        assertEquals(0x4E.toByte(), pngBytes[2])
        assertEquals(0x47.toByte(), pngBytes[3])

        val htmlItem = page2.page.items.first { it.id.value == SyntheticDebugDriveBackend.FILE_REPORT_HTML_ID }
        assertEquals(
            DrivePreviewLoadResult.Unsupported,
            backend.loadSafePreview(DriveRegion.Global, htmlItem),
        )

        // Debug scenarios.
        backend.setDebugScenario(DriveDebugScenario.Empty)
        assertEquals(
            DriveFolderLoadResult.Empty,
            backend.loadFolderPage(DriveRegion.Global, DriveUiState.ROOT_FOLDER_ID),
        )
        backend.setDebugScenario(DriveDebugScenario.Error)
        assertEquals(
            DriveFolderLoadResult.Failure(DriveErrorCode.LoadFailed),
            backend.loadFolderPage(DriveRegion.Global, DriveUiState.ROOT_FOLDER_ID),
        )
        backend.setDebugScenario(DriveDebugScenario.Offline)
        assertTrue(
            backend.loadFolderPage(DriveRegion.Global, DriveUiState.ROOT_FOLDER_ID)
                is DriveFolderLoadResult.Offline,
        )
    }

    @Test
    fun challengeCannotBeInventedReplayedOrUsedAcrossRegions() = runBlocking {
        val backend = SyntheticDebugDriveBackend(cache, stepDelayMs = 0L)
        val here = DriveRegion.Global
        val other = DriveRegion.entries.first { it != here }
        val code = SyntheticDebugDriveBackend.SYNTHETIC_TWO_FACTOR_CODE
        val expired = DriveAuthStepResult.Failure(DriveErrorCode.SessionExpired)
        assertEquals(expired, backend.submitTwoFactorCode(here, code))
        backend.beginSignIn(here, "fixture", "fixture")
        assertEquals(expired, backend.submitTwoFactorCode(other, code))
        assertTrue(backend.submitTwoFactorCode(here, code) is DriveAuthStepResult.Authenticated)
        assertEquals(expired, backend.submitTwoFactorCode(here, code))
        assertEquals(DriveFolderLoadResult.Disconnected, backend.loadFolderPage(other, DriveUiState.ROOT_FOLDER_ID))
        val page = backend.loadFolderPage(here, DriveUiState.ROOT_FOLDER_ID) as DriveFolderLoadResult.Success
        val item = page.page.items.first { it.id.value == SyntheticDebugDriveBackend.FILE_README_ID }
        assertEquals(DrivePreviewLoadResult.Failure(DriveErrorCode.SessionExpired), backend.loadSafePreview(other, item))
        assertTrue(!cache.contains(item.cacheKey!!))
        backend.signOut()
        assertEquals(expired, backend.submitTwoFactorCode(here, code))
        assertEquals(DriveFolderLoadResult.Disconnected, backend.loadFolderPage(here, DriveUiState.ROOT_FOLDER_ID))
    }

    @Test
    fun delayedChallengeCannotRestoreSessionAfterLogout() = runBlocking {
        val backend = SyntheticDebugDriveBackend(cache, stepDelayMs = 4L)
        val pending = async(start = CoroutineStart.UNDISPATCHED) {
            backend.beginSignIn(DriveRegion.Global, "fixture", "fixture")
        }
        backend.signOut()
        assertEquals(DriveAuthStepResult.Failure(DriveErrorCode.SessionExpired), pending.await())
        assertEquals(DriveFolderLoadResult.Disconnected, backend.loadFolderPage(DriveRegion.Global, DriveUiState.ROOT_FOLDER_ID))
    }
}
