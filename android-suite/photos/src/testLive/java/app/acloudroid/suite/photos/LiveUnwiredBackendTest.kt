package app.acloudroid.suite.photos

import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.data.PlatformPhotosBackendFactory
import app.acloudroid.suite.photos.model.PhotosAuthAttemptHandle
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Test

class LiveUnwiredBackendTest {

    private lateinit var tempDir: File
    private lateinit var cache: PhotosSandboxCache

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("photos-live-backend-test").toFile()
        cache = PhotosSandboxCache(tempDir)
    }

    @After
    fun tearDown() {
        tempDir.walkBottomUp().forEach {
            it.setWritable(true, true)
            it.delete()
        }
    }

    @Test
    fun liveFlavorRemainsFailClosedAndPerformsZeroLiveRequestsUntilIntegrationGatePasses() = runBlocking {
        val backend = PlatformPhotosBackendFactory.create(cache)
        assertFalse(backend.isDebugFixtureBackend)
        assertFalse(backend.isSignInSupported)

        assertEquals(
            PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable),
            backend.beginSignIn(PhotosRegion.Global, "syn-user", "syn-pass"),
        )
        assertEquals(
            PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable),
            backend.submitTwoFactorCode(
                PhotosRegion.Global,
                PhotosAuthAttemptHandle("owner-1", "a1", 0L),
                "123456",
            ),
        )
        assertEquals(
            PhotosLibraryLoadResult.Disconnected,
            backend.loadLibrary(PhotosRegion.Global, expectedOwnerId = "owner-1", expectedGeneration = 1L),
        )
        assertEquals(0, cache.stats().fileCount)
    }
}
