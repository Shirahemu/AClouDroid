package app.acloudroid.suite.photos

import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.data.PlatformPhotosBackendFactory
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

class ReleaseDisconnectedBackendTest {

    private lateinit var tempDir: File
    private lateinit var cache: PhotosSandboxCache

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("photos-release-backend-test").toFile()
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
    fun releaseFactoryAlwaysReturnsDisconnectedBackendAndForbidsFakeLogin() = runBlocking {
        val backend = PlatformPhotosBackendFactory.create(cache)
        assertFalse(backend.isDebugFixtureBackend)

        assertEquals(
            PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable),
            backend.beginSignIn(PhotosRegion.Global, "user", "pass"),
        )
        assertEquals(
            PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable),
            backend.submitTwoFactorCode(PhotosRegion.Global, "123456"),
        )
        assertEquals(
            PhotosLibraryLoadResult.Disconnected,
            backend.loadLibrary(PhotosRegion.Global),
        )
        assertEquals(0, cache.stats().fileCount)
    }
}
