package app.acloudroid.suite.photos

import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.data.PlatformPhotosBackendFactory
import app.acloudroid.suite.photos.data.SyntheticDebugPhotosBackend
import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class SyntheticDebugPhotosBackendTest {

    private lateinit var tempDir: File
    private lateinit var cache: PhotosSandboxCache

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("photos-debug-backend-test").toFile()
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
    fun debugFactoryProducesSyntheticBackendAndValidPngCacheFiles() = runBlocking {
        val backend = PlatformPhotosBackendFactory.create(cache)
        assertTrue(backend.isDebugFixtureBackend)

        val step1 = backend.beginSignIn(PhotosRegion.Global, "syn-user", "syn-pass")
        assertTrue(step1 is PhotosAuthStepResult.TwoFactorChallenge)

        val step2 = backend.submitTwoFactorCode(
            PhotosRegion.Global,
            SyntheticDebugPhotosBackend.SYNTHETIC_TWO_FACTOR_CODE,
        )
        assertTrue(step2 is PhotosAuthStepResult.Authenticated)

        backend.setDebugScenario(PhotosDebugScenario.Normal)
        val loaded = backend.loadLibrary(PhotosRegion.Global)
        assertTrue(loaded is PhotosLibraryLoadResult.Success)
        val snapshot = (loaded as PhotosLibraryLoadResult.Success).snapshot
        assertEquals(6, snapshot.items.size)
        assertEquals(4, snapshot.albums.size)

        val pngBytes = cache.openReadOnlyBytes("syn-photo-001.png")
        assertTrue("Expected valid PNG signature in read-only sandbox cache", pngBytes != null && pngBytes.size > 16)
        assertEquals(0x89.toByte(), pngBytes!![0])
        assertEquals(0x50.toByte(), pngBytes[1])
        assertEquals(0x4E.toByte(), pngBytes[2])
        assertEquals(0x47.toByte(), pngBytes[3])
    }
}
