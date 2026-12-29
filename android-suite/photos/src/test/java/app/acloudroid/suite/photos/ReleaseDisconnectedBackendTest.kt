package app.acloudroid.suite.photos

import app.acloudroid.suite.photos.data.DisconnectedReleasePhotosBackendFactory
import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Executes under `:photos:testOfflineDebugUnitTest` and `:photos:testLiveDebugUnitTest` (AGP 9
 * creates unit test tasks for debug variants only) to guarantee `offlineRelease` and `liveRelease`
 * disconnected backend behavior and wiring are always verified.
 */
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

    private fun resolvePhotosDir(): File {
        val candidates = listOf(
            File("."),
            File("photos"),
            File("android-suite/photos"),
        )
        return candidates.firstOrNull { File(it, "src/main/AndroidManifest.xml").isFile }
            ?: error("Could not locate photos module root from ${File(".").absolutePath}")
    }

    @Test
    fun releaseDisconnectedBackendForbidsFakeLoginAndPerformsZeroCacheOrNetworkWrites() = runBlocking {
        val backend = DisconnectedReleasePhotosBackendFactory.create()
        assertFalse(backend.isDebugFixtureBackend)
        assertFalse(backend.isSignInSupported)

        assertEquals(
            PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable),
            backend.beginSignIn(PhotosRegion.Global, "user", "pass"),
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

    @Test
    fun offlineReleaseAndLiveFactoriesDelegateExclusivelyToDisconnectedReleaseFactory() {
        val photosDir = resolvePhotosDir()
        listOf(
            "src/offlineRelease/java/app/acloudroid/suite/photos/data/PlatformPhotosBackendFactory.kt",
            "src/live/java/app/acloudroid/suite/photos/data/PlatformPhotosBackendFactory.kt",
        ).forEach { rel ->
            val file = File(photosDir, rel)
            assertTrue("Expected factory at $rel", file.isFile)
            val content = file.readText(Charsets.UTF_8)
            assertTrue(
                "$rel must delegate to DisconnectedReleasePhotosBackendFactory.create()",
                content.contains("DisconnectedReleasePhotosBackendFactory.create()"),
            )
            assertFalse("$rel must not reference SyntheticDebugPhotosBackend", content.contains("SyntheticDebugPhotosBackend"))
            assertFalse("$rel must not contain synthetic IDs", content.contains("syn-photo-"))
            assertFalse("$rel must not contain synthetic 2FA code", content.contains("123456"))
        }
    }
}
