package app.acloudroid.suite.photos

import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosBackendGateway
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.model.PhotosAlbum
import app.acloudroid.suite.photos.model.PhotosCleanupOutcome
import app.acloudroid.suite.photos.model.PhotosCleanupReason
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
import app.acloudroid.suite.photos.model.PhotosStartupStorageState
import app.acloudroid.suite.photos.model.PhotosStatusBanner
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosExportOutcome
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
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
    fun confirmLogoutBlocksOverlappingLoginWhileSignOutSuspendsAndIsFailClosedOnThrow() = runBlocking {
        val signOutStarted = CompletableDeferred<Unit>()
        val releaseSignOut = CompletableDeferred<Unit>()
        var loadCallsDuringLogout = 0
        var signInCallsDuringLogout = 0
        var logoutInFlight = false

        val backend = TestFixtureBackend(
            cache = cache,
            onBeginSignIn = {
                if (logoutInFlight) signInCallsDuringLogout++
            },
            onSignOut = {
                signOutStarted.complete(Unit)
                releaseSignOut.await()
                throw IllegalStateException("Synthetic backend sign-out failure")
            },
            onLoadLibrary = {
                if (logoutInFlight) loadCallsDuringLogout++
            },
        )
        val controller = PhotosAppController(scope, backend, cache)

        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
        controller.submitTwoFactorCode("123456")
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Ready }
        assertTrue(controller.uiState.value.cacheStats.fileCount > 0)

        val orderedIds = (controller.uiState.value.library as PhotosLibraryState.Ready)
            .snapshot.items.map { it.id }
        controller.openViewer(orderedIds.first(), orderedIds)
        controller.requestLogout()

        logoutInFlight = true
        controller.confirmLogout()
        signOutStarted.await()

        // Explicit LoggingOut state blocks login and authenticated ops while signOut suspends.
        assertEquals(PhotosSessionState.LoggingOut, controller.uiState.value.session)
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertNull(controller.uiState.value.viewer)
        assertFalse(controller.uiState.value.showLogoutDialog)
        assertEquals(0, controller.uiState.value.cacheStats.fileCount)
        assertEquals(0, cache.stats().fileCount)

        controller.startSignIn("syn-user-2", "syn-pass-2")
        assertEquals(PhotosSessionState.LoggingOut, controller.uiState.value.session)
        assertEquals(PhotosErrorCode.LogoutInProgress, controller.uiState.value.authError)
        assertEquals(0, signInCallsDuringLogout)

        controller.refreshLibrary()
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertEquals(0, loadCallsDuringLogout)

        // Release throwing signOut -> completes fail-closed to Disconnected and clears error.
        logoutInFlight = false
        releaseSignOut.complete(Unit)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertNull(controller.uiState.value.authError)
        assertEquals(0, controller.uiState.value.cacheStats.fileCount)

        // New login succeeds cleanly only after teardown has finished.
        controller.startSignIn("syn-user-2", "syn-pass-2")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
    }

    @Test
    fun backendIgnoringCancellationCannotOverwriteNewSessionOrDisconnectedState() = runBlocking {
        val load1Started = CompletableDeferred<Unit>()
        val releaseLoad1 = CompletableDeferred<Unit>()
        val exportStarted = CompletableDeferred<Unit>()
        val releaseExport = CompletableDeferred<Unit>()
        val authStarted = CompletableDeferred<Unit>()
        val releaseAuth = CompletableDeferred<Unit>()
        var loadCallCount = 0
        var blockNextAuth = false

        val backend = object : PhotosBackendGateway {
            override val isDebugFixtureBackend: Boolean = true

            override suspend fun beginSignIn(
                region: PhotosRegion,
                accountIdentifier: String,
                password: String,
            ): PhotosAuthStepResult {
                if (blockNextAuth) {
                    authStarted.complete(Unit)
                    awaitIgnoringCancellation(releaseAuth)
                    return PhotosAuthStepResult.Authenticated(
                        region = region,
                        displayLabel = null,
                        isSyntheticFixture = true,
                    )
                }
                return PhotosAuthStepResult.Authenticated(
                    region = region,
                    displayLabel = null,
                    isSyntheticFixture = true,
                )
            }

            override suspend fun submitTwoFactorCode(
                region: PhotosRegion,
                code: String,
            ) = PhotosAuthStepResult.Authenticated(region, null, true)

            override suspend fun signOut() = Unit

            override suspend fun loadLibrary(
                region: PhotosRegion,
                onProgress: (Float?) -> Unit,
            ): PhotosLibraryLoadResult {
                val callIndex = ++loadCallCount
                if (callIndex == 1) {
                    // Genuinely ignore cancellation and return late with progress + failure after relogin.
                    load1Started.complete(Unit)
                    awaitIgnoringCancellation(releaseLoad1)
                    onProgress(0.95f)
                    return PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
                }
                cache.putReadOnly("fresh-item.png", byteArrayOf(3, 4, 5))
                val freshItem = PhotosMediaItem(
                    id = "syn-fresh-1",
                    displayName = "SYN_FRESH_1.png",
                    contentDescription = "Fresh synthetic item",
                    sectionId = "sec-fresh",
                    sectionTitle = "Fresh",
                    capturedLabel = "2026-09-20 10:00",
                    mediaType = PhotosMediaType.Photo,
                    mimeType = "image/png",
                    widthPx = 800,
                    heightPx = 600,
                    cacheKey = "fresh-item.png",
                    isCachedLocally = true,
                )
                return PhotosLibraryLoadResult.Success(
                    PhotosLibrarySnapshot(items = listOf(freshItem), albums = emptyList()),
                )
            }
        }

        val controller = PhotosAppController(scope, backend, cache)
        controller.setConsentGranted(true)

        // Epoch 1: sign in starts load #1 (which ignores cancellation) and a non-cancellable export.
        controller.startSignIn("syn-1", "pass-1")
        load1Started.await()
        controller.runExport {
            exportStarted.complete(Unit)
            awaitIgnoringCancellation(releaseExport)
            PhotosExportOutcome.Success
        }
        exportStarted.await()

        // Logout while load #1 and export #1 are still in flight.
        controller.confirmLogout()
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }

        // Release late export #1: must NOT publish stale ExportSuccess banner.
        releaseExport.complete(Unit)
        delay(20L)
        assertNull(controller.uiState.value.statusBanner)

        // Epoch 2: sign in again and load fresh library (#2).
        controller.startSignIn("syn-2", "pass-2")
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Ready }
        val freshReady = controller.uiState.value.library as PhotosLibraryState.Ready
        assertEquals("syn-fresh-1", freshReady.snapshot.items.single().id)

        // Now release stale load #1 (ignores cancellation, emits progress 0.95f and returns Failure):
        // must NOT overwrite Epoch 2's Ready library state.
        releaseLoad1.complete(Unit)
        delay(30L)
        assertTrue(controller.uiState.value.session is PhotosSessionState.SignedIn)
        assertTrue(controller.uiState.value.library is PhotosLibraryState.Ready)
        assertEquals(
            "syn-fresh-1",
            (controller.uiState.value.library as PhotosLibraryState.Ready).snapshot.items.single().id,
        )

        // Logout, start a non-cancellable auth, cancel it, then release late auth success:
        // must NOT overwrite Disconnected.
        controller.confirmLogout()
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        blockNextAuth = true
        controller.startSignIn("syn-3", "pass-3")
        authStarted.await()
        controller.cancelActiveAuth()
        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)
        releaseAuth.complete(Unit)
        delay(30L)
        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)
    }

    @Test
    fun failedCacheCleanupDuringLogoutEntersCleanupPendingAndRecoversOnSafeRetry() = runBlocking {
        var allowDelete = true
        val guardedCache = PhotosSandboxCache(
            cacheRootDir = tempDir,
            deleteFile = { file ->
                if (!allowDelete) {
                    false
                } else {
                    file.setWritable(true, true)
                    file.delete()
                }
            },
        )
        val backend = TestFixtureBackend(guardedCache)
        val controller = PhotosAppController(scope, backend, guardedCache)

        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
        controller.submitTwoFactorCode("123456")
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Ready }
        assertTrue(guardedCache.stats().fileCount > 0)

        // Simulate cache delete failure during logout.
        allowDelete = false
        controller.confirmLogout()
        waitUntil { controller.uiState.value.session is PhotosSessionState.CleanupPending }

        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.LogoutCleanupFailed),
            controller.uiState.value.session,
        )
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertEquals(PhotosErrorCode.CleanupFailed, controller.uiState.value.authError)

        // Sign-in remains blocked while CleanupPending.
        controller.startSignIn("syn-user-2", "syn-pass-2")
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.LogoutCleanupFailed),
            controller.uiState.value.session,
        )
        assertEquals(PhotosErrorCode.CleanupFailed, controller.uiState.value.authError)

        // Retry while delete still fails stays CleanupPending.
        controller.retryLogoutCleanup()
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.LogoutCleanupFailed),
            controller.uiState.value.session,
        )

        // Once filesystem allows deletion, safe retry completes cleanup and allows normal sign-in.
        allowDelete = true
        controller.retryLogoutCleanup()
        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)
        assertNull(controller.uiState.value.authError)
        assertEquals(0, controller.uiState.value.cacheStats.fileCount)
        assertEquals(0, guardedCache.stats().fileCount)

        controller.startSignIn("syn-user-2", "syn-pass-2")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
    }

    @Test
    fun coldStartNeverAutoRestoresAndBlocksAccessWhenStorageStateIsUncertain() = runBlocking {
        var cleanupOutcome = PhotosCleanupOutcome.Uncertain
        var signInCalls = 0
        var loadCalls = 0
        val backend = TestFixtureBackend(
            cache = cache,
            startupStorageState = PhotosStartupStorageState.Uncertain,
            onClearArtifacts = { cleanupOutcome },
            onBeginSignIn = { signInCalls++ },
            onLoadLibrary = { loadCalls++ },
        )

        val controller = PhotosAppController(scope, backend, cache)

        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.StartupStorageUncertain),
            controller.uiState.value.session,
        )
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertEquals(PhotosErrorCode.StartupStorageUncertain, controller.uiState.value.authError)

        // Sign-in and data access stay blocked while uncertain.
        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        controller.refreshLibrary()
        assertEquals(0, signInCalls)
        assertEquals(0, loadCalls)
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.StartupStorageUncertain),
            controller.uiState.value.session,
        )

        // Retry while still uncertain remains CleanupPending.
        controller.retryLogoutCleanup()
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.StartupStorageUncertain),
            controller.uiState.value.session,
        )

        // Once cleanup confirms clean, controller transitions to Disconnected and allows explicit sign-in.
        cleanupOutcome = PhotosCleanupOutcome.ConfirmedClean
        controller.retryLogoutCleanup()
        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)
        assertNull(controller.uiState.value.authError)

        controller.startSignIn("syn-user", "syn-pass")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
        assertEquals(1, signInCalls)
    }

    @Test
    fun coldStartCleansResidualCacheOrEntersCleanupPendingOnFailure() = runBlocking {
        // Case 1: leftover cache + RequiresCleanup succeeds automatically on cold start (still Disconnected).
        cache.putReadOnly("residual-1.png", byteArrayOf(1, 2, 3))
        var artifactClears = 0
        val cleanBackend = TestFixtureBackend(
            cache = cache,
            startupStorageState = PhotosStartupStorageState.RequiresCleanup,
            onClearArtifacts = {
                artifactClears++
                PhotosCleanupOutcome.ConfirmedClean
            },
        )
        val cleanController = PhotosAppController(scope, cleanBackend, cache)
        assertEquals(PhotosSessionState.Disconnected, cleanController.uiState.value.session)
        assertEquals(PhotosLibraryState.Disconnected, cleanController.uiState.value.library)
        assertEquals(0, cache.stats().fileCount)
        assertEquals(1, artifactClears)

        // Case 2: leftover cache cannot be deleted on cold start -> CleanupPending(StartupCleanupFailed).
        var allowDelete = true
        val failingCache = PhotosSandboxCache(
            cacheRootDir = tempDir,
            deleteFile = { file ->
                if (!allowDelete) {
                    false
                } else {
                    file.setWritable(true, true)
                    file.delete()
                }
            },
        )
        failingCache.putReadOnly("residual-2.png", byteArrayOf(4, 5, 6))
        allowDelete = false

        val failingController = PhotosAppController(scope, TestFixtureBackend(failingCache), failingCache)
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.StartupCleanupFailed),
            failingController.uiState.value.session,
        )
        assertEquals(PhotosErrorCode.CleanupFailed, failingController.uiState.value.authError)

        failingController.setConsentGranted(true)
        failingController.startSignIn("syn-user", "syn-pass")
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.StartupCleanupFailed),
            failingController.uiState.value.session,
        )

        allowDelete = true
        failingController.retryLogoutCleanup()
        assertEquals(PhotosSessionState.Disconnected, failingController.uiState.value.session)
        assertEquals(0, failingCache.stats().fileCount)
    }

    private suspend fun awaitIgnoringCancellation(gate: CompletableDeferred<Unit>) {
        try {
            gate.await()
        } catch (_: CancellationException) {
            try {
                withContext(NonCancellable) { gate.await() }
            } catch (_: CancellationException) {
                // Deliberately ignore cancellation to simulate a misbehaving backend returning late.
            }
        }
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
        private val startupStorageState: PhotosStartupStorageState = PhotosStartupStorageState.Clean,
        private val onClearArtifacts: (() -> PhotosCleanupOutcome)? = null,
        private val onBeginSignIn: (() -> Unit)? = null,
        private val onSignOut: (suspend () -> Unit)? = null,
        private val onLoadLibrary: (() -> Unit)? = null,
    ) : PhotosBackendGateway {
        override val isDebugFixtureBackend: Boolean = true
        private var scenario: PhotosDebugScenario = PhotosDebugScenario.Normal

        override fun inspectStartupStorageState(): PhotosStartupStorageState = startupStorageState

        override fun clearPreviousSessionArtifacts(): PhotosCleanupOutcome =
            onClearArtifacts?.invoke() ?: PhotosCleanupOutcome.ConfirmedClean

        override fun setDebugScenario(scenario: PhotosDebugScenario) {
            this.scenario = scenario
        }

        override suspend fun beginSignIn(
            region: PhotosRegion,
            accountIdentifier: String,
            password: String,
        ): PhotosAuthStepResult {
            onBeginSignIn?.invoke()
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
