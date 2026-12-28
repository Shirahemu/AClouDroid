package app.acloudroid.suite.photos

import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosBackendGateway
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.model.PhotosAlbum
import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosDestination
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosLibraryState
import app.acloudroid.suite.photos.model.PhotosMediaFilter
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosMediaType
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.model.PhotosSessionState
import app.acloudroid.suite.photos.model.PhotosStatusBanner
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class PhotosStateMachineTest {

    private lateinit var tempDir: File
    private lateinit var cache: PhotosSandboxCache
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("photos-state-machine-test").toFile()
        cache = PhotosSandboxCache(tempDir)
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
    }

    @After
    fun tearDown() {
        scope.cancel()
        tempDir.walkBottomUp().forEach {
            it.setWritable(true, true)
            it.delete()
        }
    }

    @Test
    fun releaseStyleDisconnectedBackendRefusesFakeLoginAndIgnoresDebugScenarios() {
        val disconnectedBackend = object : PhotosBackendGateway {
            override val isDebugFixtureBackend: Boolean = false
            override suspend fun beginSignIn(
                region: PhotosRegion,
                accountIdentifier: String,
                password: String,
            ) = PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)

            override suspend fun submitTwoFactorCode(
                region: PhotosRegion,
                code: String,
            ) = PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)

            override suspend fun signOut() = Unit
            override suspend fun loadLibrary(
                region: PhotosRegion,
                onProgress: (Float?) -> Unit,
            ) = PhotosLibraryLoadResult.Disconnected
        }

        val controller = PhotosAppController(scope, disconnectedBackend, cache)
        assertFalse(controller.uiState.value.isDebugFixtureBackend)
        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)

        controller.setConsentGranted(true)
        controller.startSignIn("synthetic-user", "synthetic-pass")

        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertEquals(PhotosErrorCode.BackendUnavailable, controller.uiState.value.authError)

        controller.selectDebugScenario(PhotosDebugScenario.Error)
        assertEquals(PhotosDebugScenario.Normal, controller.uiState.value.debugScenario)
    }

    @Test
    fun syntheticFixtureFlowEnforcesConsentRegionTwoFactorLibraryAndLogoutCleanup() = runBlocking {
        val backend = TestFixtureBackend(cache)
        val controller = PhotosAppController(scope, backend, cache)

        // Consent required before sign-in.
        controller.startSignIn("syn-user", "syn-pass")
        assertEquals(PhotosErrorCode.ConsentRequired, controller.uiState.value.authError)

        controller.setConsentGranted(true)
        controller.selectRegion(PhotosRegion.ChinaMainland)
        controller.startSignIn("syn-user", "syn-pass")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }

        // Invalid 2FA code stays on TwoFactorRequired with sanitized error.
        controller.submitTwoFactorCode("000000")
        waitUntil { controller.uiState.value.authError == PhotosErrorCode.InvalidTwoFactorCode }
        assertTrue(controller.uiState.value.session is PhotosSessionState.TwoFactorRequired)

        // Valid synthetic 2FA signs in and loads synthetic library into read-only cache.
        controller.submitTwoFactorCode("123456")
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Ready }

        val session = controller.uiState.value.session as PhotosSessionState.SignedIn
        assertEquals(PhotosRegion.ChinaMainland, session.region)
        assertNull("Privacy-preserving default hides exact identifier", session.displayLabel)
        assertTrue(session.isSyntheticFixture)
        assertTrue(controller.uiState.value.cacheStats.fileCount > 0)

        // Filtering, selection, album opening, and media viewer navigation.
        val ready = controller.uiState.value.library as PhotosLibraryState.Ready
        val videos = PhotosAppController.filterItems(ready.snapshot.items, PhotosMediaFilter.VideosOnly)
        assertEquals(1, videos.size)
        val cached = PhotosAppController.filterItems(ready.snapshot.items, PhotosMediaFilter.CachedOnly)
        assertEquals(1, cached.size)

        val orderedIds = ready.snapshot.items.map { it.id }
        controller.onMediaTileLongClick(orderedIds.first())
        assertTrue(controller.uiState.value.selectionMode)
        assertEquals(setOf(orderedIds.first()), controller.uiState.value.selectedMediaIds)
        controller.clearSelection()
        assertFalse(controller.uiState.value.selectionMode)

        controller.openViewer(orderedIds.first(), orderedIds)
        assertNotNull(controller.uiState.value.viewer)
        assertEquals(0, controller.uiState.value.viewer?.currentIndex)
        controller.viewerNext()
        assertEquals(1, controller.uiState.value.viewer?.currentIndex)
        controller.toggleViewerMetadata()
        assertTrue(controller.uiState.value.viewer?.showMetadata == true)
        controller.toggleViewerZoom()
        assertTrue(controller.uiState.value.viewer?.isZoomedIn == true)
        controller.viewerPrevious()
        assertEquals(0, controller.uiState.value.viewer?.currentIndex)
        assertFalse(controller.uiState.value.viewer?.isZoomedIn == true)
        controller.closeViewer()
        assertNull(controller.uiState.value.viewer)

        controller.openAlbum(ready.snapshot.albums.first().id)
        assertEquals(PhotosDestination.Albums, controller.uiState.value.selectedDestination)
        assertEquals(ready.snapshot.albums.first().id, controller.uiState.value.activeAlbumId)
        controller.closeAlbum()
        assertNull(controller.uiState.value.activeAlbumId)

        // Logout confirmation clears session and removes sandbox cache.
        controller.requestLogout()
        assertTrue(controller.uiState.value.showLogoutDialog)
        controller.confirmLogout()
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertEquals(0, controller.uiState.value.cacheStats.fileCount)
    }

    @Test
    fun supportsSlowLoadCancellationEmptyErrorAndOfflineScenarios() = runBlocking {
        val backend = TestFixtureBackend(cache)
        val controller = PhotosAppController(scope, backend, cache)

        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
        controller.submitTwoFactorCode("123456")
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Ready }

        // SlowLoad + cancellation
        controller.selectDebugScenario(PhotosDebugScenario.SlowLoad)
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Loading }
        controller.cancelActiveLoad()
        waitUntil { controller.uiState.value.library !is PhotosLibraryState.Loading }
        assertEquals(PhotosStatusBanner.Cancelled, controller.uiState.value.statusBanner)

        // Empty
        controller.selectDebugScenario(PhotosDebugScenario.Empty)
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Empty }

        // Error
        controller.selectDebugScenario(PhotosDebugScenario.Error)
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Error }
        assertEquals(
            PhotosErrorCode.LoadFailed,
            (controller.uiState.value.library as PhotosLibraryState.Error).errorCode,
        )

        // Offline with cached subset
        controller.selectDebugScenario(PhotosDebugScenario.Offline)
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Offline }
        val offline = controller.uiState.value.library as PhotosLibraryState.Offline
        assertNotNull(offline.cachedSnapshot)
        assertTrue(offline.cachedSnapshot!!.items.all { it.isCachedLocally })
    }

    @Test
    fun confirmLogoutIsFailClosedWhileSignOutSuspendsAndWhenSignOutThrows() = runBlocking {
        val signOutStarted = CompletableDeferred<Unit>()
        val releaseSignOut = CompletableDeferred<Unit>()
        var loadCallsAfterLogout = 0
        var logoutInFlight = false
        val backend = TestFixtureBackend(
            cache = cache,
            onSignOut = {
                signOutStarted.complete(Unit)
                releaseSignOut.await()
                throw IllegalStateException("Synthetic backend sign-out failure")
            },
            onLoadLibrary = {
                if (logoutInFlight) loadCallsAfterLogout++
            },
        )
        val controller = PhotosAppController(scope, backend, cache)

        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
        controller.submitTwoFactorCode("123456")
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Ready }
        assertTrue(controller.uiState.value.cacheStats.fileCount > 0)

        // Open viewer and selection before logging out to verify immediate teardown.
        val orderedIds = (controller.uiState.value.library as PhotosLibraryState.Ready)
            .snapshot.items.map { it.id }
        controller.openViewer(orderedIds.first(), orderedIds)
        controller.requestLogout()
        assertTrue(controller.uiState.value.showLogoutDialog)

        logoutInFlight = true
        controller.confirmLogout()
        signOutStarted.await()

        // While backend.signOut() is still suspended, session, UI, and cache must already be disconnected/wiped.
        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertNull(controller.uiState.value.viewer)
        assertFalse(controller.uiState.value.showLogoutDialog)
        assertEquals(0, controller.uiState.value.cacheStats.fileCount)
        assertEquals(0, cache.stats().fileCount)

        // Attempting new authenticated operations while signOut() is suspended must be rejected.
        controller.refreshLibrary()
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertEquals(0, loadCallsAfterLogout)

        // Even when backend.signOut() throws, controller stays cleanly disconnected with empty cache.
        releaseSignOut.complete(Unit)
        delay(50L)
        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertNull(controller.uiState.value.authError)
        assertEquals(0, controller.uiState.value.cacheStats.fileCount)
        assertEquals(0, cache.stats().fileCount)
    }

    private suspend fun waitUntil(timeoutMs: Long = 3_000L, predicate: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (!predicate()) {
            if (System.currentTimeMillis() >= deadline) {
                throw AssertionError("Timed out waiting for expected state")
            }
            delay(10L)
        }
    }

    private class TestFixtureBackend(
        private val cache: PhotosSandboxCache,
        private val onSignOut: (suspend () -> Unit)? = null,
        private val onLoadLibrary: (() -> Unit)? = null,
    ) : PhotosBackendGateway {
        override val isDebugFixtureBackend: Boolean = true
        private var scenario: PhotosDebugScenario = PhotosDebugScenario.Normal

        override fun setDebugScenario(scenario: PhotosDebugScenario) {
            this.scenario = scenario
        }

        override suspend fun beginSignIn(
            region: PhotosRegion,
            accountIdentifier: String,
            password: String,
        ): PhotosAuthStepResult {
            delay(10L)
            return PhotosAuthStepResult.TwoFactorChallenge(region)
        }

        override suspend fun submitTwoFactorCode(
            region: PhotosRegion,
            code: String,
        ): PhotosAuthStepResult {
            delay(10L)
            return if (code == "123456") {
                PhotosAuthStepResult.Authenticated(region, displayLabel = null, isSyntheticFixture = true)
            } else {
                PhotosAuthStepResult.Failure(PhotosErrorCode.InvalidTwoFactorCode)
            }
        }

        override suspend fun signOut() {
            onSignOut?.invoke()
        }

        override suspend fun loadLibrary(
            region: PhotosRegion,
            onProgress: (Float?) -> Unit,
        ): PhotosLibraryLoadResult {
            onLoadLibrary?.invoke()
            return when (scenario) {
                PhotosDebugScenario.Empty -> PhotosLibraryLoadResult.Empty
                PhotosDebugScenario.Error -> PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
                PhotosDebugScenario.Offline -> {
                    cache.putReadOnly("syn-test-1.png", byteArrayOf(1, 2, 3))
                    val item = sampleItems().first().copy(isCachedLocally = true)
                    PhotosLibraryLoadResult.Offline(PhotosLibrarySnapshot(listOf(item), sampleAlbums()))
                }

                PhotosDebugScenario.SlowLoad -> {
                    onProgress(0.25f)
                    delay(2_000L)
                    PhotosLibraryLoadResult.Success(PhotosLibrarySnapshot(sampleItems(), sampleAlbums()))
                }

                PhotosDebugScenario.Normal -> {
                    cache.putReadOnly("syn-test-1.png", byteArrayOf(1, 2, 3))
                    PhotosLibraryLoadResult.Success(PhotosLibrarySnapshot(sampleItems(), sampleAlbums()))
                }
            }
        }

        private fun sampleItems(): List<PhotosMediaItem> = listOf(
            PhotosMediaItem(
                id = "syn-test-1",
                displayName = "SYN_TEST_1.png",
                contentDescription = "Synthetic test photo",
                sectionId = "sec-1",
                sectionTitle = "September 2026",
                capturedLabel = "2026-09-18 09:00",
                mediaType = PhotosMediaType.Photo,
                mimeType = "image/png",
                widthPx = 1000,
                heightPx = 1000,
                cacheKey = "syn-test-1.png",
                isCachedLocally = true,
            ),
            PhotosMediaItem(
                id = "syn-test-2",
                displayName = "SYN_TEST_2.png",
                contentDescription = "Synthetic test video",
                sectionId = "sec-1",
                sectionTitle = "September 2026",
                capturedLabel = "2026-09-17 09:00",
                mediaType = PhotosMediaType.Video,
                mimeType = "image/png",
                widthPx = 1920,
                heightPx = 1080,
                durationLabel = "0:15",
                cacheKey = "syn-test-2.png",
                isCachedLocally = false,
            ),
        )

        private fun sampleAlbums(): List<PhotosAlbum> = listOf(
            PhotosAlbum(
                id = "syn-album-1",
                title = "Synthetic Album",
                itemIds = listOf("syn-test-1", "syn-test-2"),
            ),
        )
    }
}
