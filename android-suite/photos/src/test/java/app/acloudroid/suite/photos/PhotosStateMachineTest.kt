package app.acloudroid.suite.photos

import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosBackendGateway
import app.acloudroid.suite.photos.data.PhotosBridgeAuthPayload
import app.acloudroid.suite.photos.data.PhotosBridgeClientIdPolicy
import app.acloudroid.suite.photos.data.PhotosBridgeLibraryPayload
import app.acloudroid.suite.photos.data.PhotosBridgeResult
import app.acloudroid.suite.photos.data.PhotosInitialPersistenceBinding
import app.acloudroid.suite.photos.data.PhotosIntegrationBridgeAdapter
import app.acloudroid.suite.photos.data.PhotosJniLoadFramePolicy
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.data.PhotosMediaPublishOutcome
import app.acloudroid.suite.photos.data.PhotosMediaStagingLease
import app.acloudroid.suite.photos.data.PhotosNativeBridgePort
import app.acloudroid.suite.photos.data.PhotosSessionCleanupPort
import app.acloudroid.suite.photos.data.UnwiredPhotosNativeBridgePort
import app.acloudroid.suite.photos.data.UnwiredPhotosSessionCleanupPort
import app.acloudroid.suite.photos.model.PhotosAlbum
import app.acloudroid.suite.photos.model.PhotosAuthAttemptHandle
import app.acloudroid.suite.photos.model.PhotosBridgeSessionStateKind
import app.acloudroid.suite.photos.model.PhotosCleanupOutcome
import app.acloudroid.suite.photos.model.PhotosCleanupReason
import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosDestination
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosLibraryState
import app.acloudroid.suite.photos.model.PhotosMediaFilter
import app.acloudroid.suite.photos.model.PhotosMediaHandle
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosMediaType
import app.acloudroid.suite.photos.model.PhotosMediaVariant
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.model.PhotosSessionState
import app.acloudroid.suite.photos.model.PhotosStartupStorageState
import app.acloudroid.suite.photos.model.PhotosStatusBanner
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import java.io.File
import java.nio.file.Files
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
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
    fun releaseStyleDisconnectedBackendRefusesFakeLoginAndIgnoresDebugScenarios() = runBlocking {
        val disconnectedBackend = PhotosIntegrationBridgeAdapter(
            nativeBridge = UnwiredPhotosNativeBridgePort,
            sessionCleanup = UnwiredPhotosSessionCleanupPort,
        )

        val controller = PhotosAppController(scope, disconnectedBackend, cache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        assertFalse(controller.uiState.value.isDebugFixtureBackend)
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
    fun syntheticFixtureFlowEnforcesConsentRegionAttemptGenerationLibraryAndLogoutCleanup() = runBlocking {
        val backend = TestFixtureBackend(cache)
        val controller = PhotosAppController(scope, backend, cache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }

        // Consent required before sign-in.
        controller.startSignIn("syn-user", "syn-pass")
        assertEquals(PhotosErrorCode.ConsentRequired, controller.uiState.value.authError)

        controller.setConsentGranted(true)
        controller.selectRegion(PhotosRegion.ChinaMainland)
        controller.startSignIn("syn-user", "syn-pass")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
        val challenge = controller.uiState.value.session as PhotosSessionState.TwoFactorRequired
        assertTrue(challenge.attemptHandle.ownerId.isNotBlank())
        assertTrue(challenge.attemptHandle.attemptId.isNotBlank())
        assertTrue(challenge.attemptHandle.generation >= 0L)

        // Invalid 2FA code stays on TwoFactorRequired with sanitized error.
        controller.submitTwoFactorCode("000000")
        waitUntil { controller.uiState.value.authError == PhotosErrorCode.InvalidTwoFactorCode }
        assertTrue(controller.uiState.value.session is PhotosSessionState.TwoFactorRequired)

        // Valid synthetic 2FA signs in with monotonic generation and loads library.
        controller.submitTwoFactorCode("123456")
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Ready }

        val session = controller.uiState.value.session as PhotosSessionState.SignedIn
        assertEquals(PhotosRegion.ChinaMainland, session.region)
        assertEquals(1L, session.generation)
        assertNull("Privacy-preserving default hides exact identifier", session.displayLabel)
        assertTrue(session.isSyntheticFixture)
        assertTrue(controller.uiState.value.cacheStats.fileCount > 0)

        // Filtering, selection, album opening, and read-only media viewer navigation.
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
        val controller = PhotosAppController(scope, backend, cache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }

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
            onSignOut = { _ ->
                signOutStarted.complete(Unit)
                releaseSignOut.await()
                throw IllegalStateException("Synthetic backend sign-out failure")
            },
            onLoadLibrary = {
                if (logoutInFlight) loadCallsDuringLogout++
            },
        )
        val controller = PhotosAppController(scope, backend, cache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }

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

        assertEquals(PhotosSessionState.LoggingOut, controller.uiState.value.session)
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertNull(controller.uiState.value.viewer)
        assertFalse(controller.uiState.value.showLogoutDialog)
        assertEquals(0, cache.stats().fileCount)

        controller.startSignIn("syn-user-2", "syn-pass-2")
        assertEquals(PhotosSessionState.LoggingOut, controller.uiState.value.session)
        assertEquals(PhotosErrorCode.LogoutInProgress, controller.uiState.value.authError)
        assertEquals(0, signInCallsDuringLogout)

        controller.refreshLibrary()
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertEquals(0, loadCallsDuringLogout)

        logoutInFlight = false
        releaseSignOut.complete(Unit)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertNull(controller.uiState.value.authError)
        assertEquals(0, controller.uiState.value.cacheStats.fileCount)

        controller.startSignIn("syn-user-2", "syn-pass-2")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
    }

    @Test
    fun commitPointCancellationTearsDownCommittedSessionAndRespectsCleanupFailure() = runBlocking {
        val authStarted = CompletableDeferred<Unit>()
        val releaseAuth = CompletableDeferred<Unit>()
        val signOutRecorded = CompletableDeferred<Pair<String?, Long?>>()
        var cleanupOutcome = PhotosCleanupOutcome.Failed

        val backend = object : PhotosBackendGateway {
            override val isSignInSupported: Boolean = true
            override val isDebugFixtureBackend: Boolean = true

            override fun clearPreviousSessionArtifacts(): PhotosCleanupOutcome = cleanupOutcome

            override suspend fun beginSignIn(
                region: PhotosRegion,
                accountIdentifier: String,
                password: String,
            ): PhotosAuthStepResult {
                authStarted.complete(Unit)
                // Simulate crossing the irreversible commit point despite coroutine cancellation.
                awaitIgnoringCancellation(releaseAuth)
                return PhotosAuthStepResult.Authenticated(
                    region = region,
                    ownerId = "syn-owner-commit",
                    generation = 42L,
                    displayLabel = null,
                    isSyntheticFixture = true,
                )
            }

            override suspend fun submitTwoFactorCode(
                region: PhotosRegion,
                attemptHandle: PhotosAuthAttemptHandle,
                code: String,
            ) = PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)

            override suspend fun signOut(expectedOwnerId: String?, expectedGeneration: Long?) {
                signOutRecorded.complete(expectedOwnerId to expectedGeneration)
            }

            override suspend fun loadLibrary(
                region: PhotosRegion,
                expectedOwnerId: String,
                expectedGeneration: Long,
                onProgress: (Float?) -> Unit,
            ) = PhotosLibraryLoadResult.Empty
        }

        val controller = PhotosAppController(scope, backend, cache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        controller.setConsentGranted(true)

        // Start auth, cancel in UI, then backend finishes committing (owner, 42L) -> must signOut(owner, 42L).
        controller.startSignIn("syn-commit", "syn-pass")
        authStarted.await()
        controller.cancelActiveAuth()
        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)

        releaseAuth.complete(Unit)
        assertEquals("syn-owner-commit" to 42L, signOutRecorded.await())
        waitUntil { controller.uiState.value.session is PhotosSessionState.CleanupPending }
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.LogoutCleanupFailed),
            controller.uiState.value.session,
        )

        // Retry cleanup once storage recovers -> Disconnected.
        cleanupOutcome = PhotosCleanupOutcome.ConfirmedClean
        controller.retryLogoutCleanup()
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
    }

    @Test
    fun staleGenerationLoadResultAndStaleAuthAttemptAreStrictlyIsolated() = runBlocking {
        val load1Started = CompletableDeferred<Unit>()
        val releaseLoad1 = CompletableDeferred<Unit>()
        val generationSeq = AtomicLong(0L)
        val loadCalls = AtomicInteger(0)

        val backend = object : PhotosBackendGateway {
            override val isSignInSupported: Boolean = true
            override val isDebugFixtureBackend: Boolean = true

            override suspend fun beginSignIn(
                region: PhotosRegion,
                accountIdentifier: String,
                password: String,
            ) = PhotosAuthStepResult.Authenticated(
                region = region,
                ownerId = "syn-owner-gen",
                generation = generationSeq.incrementAndGet(),
                displayLabel = null,
                isSyntheticFixture = true,
            )

            override suspend fun submitTwoFactorCode(
                region: PhotosRegion,
                attemptHandle: PhotosAuthAttemptHandle,
                code: String,
            ) = PhotosAuthStepResult.Failure(PhotosErrorCode.StaleAuthAttempt)

            override suspend fun signOut(expectedOwnerId: String?, expectedGeneration: Long?) = Unit

            override suspend fun loadLibrary(
                region: PhotosRegion,
                expectedOwnerId: String,
                expectedGeneration: Long,
                onProgress: (Float?) -> Unit,
            ): PhotosLibraryLoadResult {
                val callIndex = loadCalls.incrementAndGet()
                if (callIndex == 1) {
                    load1Started.complete(Unit)
                    awaitIgnoringCancellation(releaseLoad1)
                    onProgress(0.95f)
                    return PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
                }
                cache.putReadOnly("fresh-item.png", byteArrayOf(3, 4, 5))
                val freshItem = PhotosMediaItem(
                    id = "syn-fresh-gen2",
                    displayName = "SYN_FRESH_GEN2.png",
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
                    ownerId = expectedOwnerId,
                    generation = expectedGeneration,
                    snapshot = PhotosLibrarySnapshot(items = listOf(freshItem), albums = emptyList()),
                )
            }
        }

        val controller = PhotosAppController(scope, backend, cache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        controller.setConsentGranted(true)

        // Generation 1 starts load #1 (ignores cancellation).
        controller.startSignIn("syn-1", "pass-1")
        load1Started.await()

        // Logout and sign into Generation 2.
        controller.confirmLogout()
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        controller.startSignIn("syn-2", "pass-2")
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Ready }
        assertEquals(2L, (controller.uiState.value.session as PhotosSessionState.SignedIn).generation)

        // Release stale Generation 1 load -> must NOT overwrite Generation 2 Ready state.
        releaseLoad1.complete(Unit)
        delay(30L)
        val ready = controller.uiState.value.library as PhotosLibraryState.Ready
        assertEquals("syn-fresh-gen2", ready.snapshot.items.single().id)
    }

    @Test
    fun commitUncertainTransitionsFailClosedToCleanupPendingUntilRetrySucceeds() = runBlocking {
        var cleanupOutcome = PhotosCleanupOutcome.Failed
        val backend = object : PhotosBackendGateway {
            override val isSignInSupported: Boolean = true
            override val isDebugFixtureBackend: Boolean = true

            override fun clearPreviousSessionArtifacts(): PhotosCleanupOutcome = cleanupOutcome

            override suspend fun beginSignIn(
                region: PhotosRegion,
                accountIdentifier: String,
                password: String,
            ) = PhotosAuthStepResult.CommitUncertain

            override suspend fun submitTwoFactorCode(
                region: PhotosRegion,
                attemptHandle: PhotosAuthAttemptHandle,
                code: String,
            ) = PhotosAuthStepResult.CommitUncertain

            override suspend fun signOut(expectedOwnerId: String?, expectedGeneration: Long?) = Unit
            override suspend fun loadLibrary(
                region: PhotosRegion,
                expectedOwnerId: String,
                expectedGeneration: Long,
                onProgress: (Float?) -> Unit,
            ) = PhotosLibraryLoadResult.CommitUncertain
        }

        val controller = PhotosAppController(scope, backend, cache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")

        waitUntil { controller.uiState.value.session is PhotosSessionState.CleanupPending }
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.CommitUncertain),
            controller.uiState.value.session,
        )
        assertEquals(PhotosErrorCode.CommitUncertain, controller.uiState.value.authError)

        // Retry fails while storage still reports Failed.
        controller.retryLogoutCleanup()
        delay(20L)
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.CommitUncertain),
            controller.uiState.value.session,
        )

        // Retry succeeds -> Disconnected.
        cleanupOutcome = PhotosCleanupOutcome.ConfirmedClean
        controller.retryLogoutCleanup()
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        assertNull(controller.uiState.value.authError)
    }

    @Test
    fun blockingColdStartLogoutAndCleanupExecuteOffCallerUiThread() = runBlocking {
        val callerThread = Thread.currentThread()
        val ioThreadRef = AtomicReference<Thread?>()
        val ioExecutor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "photos-test-io-thread").also { ioThreadRef.set(it) }
        }
        val ioDispatcher = ioExecutor.asCoroutineDispatcher()
        val observedCalls = mutableListOf<Pair<String, Thread>>()

        try {
            val backend = object : PhotosBackendGateway {
                override val isSignInSupported: Boolean = true
                override val isDebugFixtureBackend: Boolean = true

                override fun inspectStartupStorageState(): PhotosStartupStorageState {
                    observedCalls.add("inspect" to Thread.currentThread())
                    return PhotosStartupStorageState.RequiresCleanup
                }

                override fun clearPreviousSessionArtifacts(): PhotosCleanupOutcome {
                    observedCalls.add("cleanup" to Thread.currentThread())
                    return PhotosCleanupOutcome.ConfirmedClean
                }

                override suspend fun beginSignIn(
                    region: PhotosRegion,
                    accountIdentifier: String,
                    password: String,
                ): PhotosAuthStepResult {
                    observedCalls.add("signin" to Thread.currentThread())
                    return PhotosAuthStepResult.Authenticated(region, "syn-owner-io", 1L, null, true)
                }

                override suspend fun submitTwoFactorCode(
                    region: PhotosRegion,
                    attemptHandle: PhotosAuthAttemptHandle,
                    code: String,
                ) = PhotosAuthStepResult.Authenticated(region, attemptHandle.ownerId, 1L, null, true)

                override suspend fun signOut(expectedOwnerId: String?, expectedGeneration: Long?) {
                    observedCalls.add("signout" to Thread.currentThread())
                }

                override suspend fun loadLibrary(
                    region: PhotosRegion,
                    expectedOwnerId: String,
                    expectedGeneration: Long,
                    onProgress: (Float?) -> Unit,
                ): PhotosLibraryLoadResult {
                    observedCalls.add("load" to Thread.currentThread())
                    return PhotosLibraryLoadResult.Empty
                }
            }

            val controller = PhotosAppController(scope, backend, cache, ioDispatcher)
            waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }

            controller.setConsentGranted(true)
            controller.startSignIn("syn-user", "syn-pass")
            waitUntil { controller.uiState.value.library is PhotosLibraryState.Empty }

            controller.confirmLogout()
            waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }

            val expectedIoThread = ioThreadRef.get()
            assertNotNull("Expected dedicated IO thread to be created", expectedIoThread)
            assertTrue("Expected IO calls to be recorded", observedCalls.size >= 5)
            observedCalls.forEach { (op, thread) ->
                assertTrue(
                    "Expected $op to run on dedicated IO thread, got ${thread.name}",
                    thread === expectedIoThread,
                )
                assertNotEquals(
                    "Blocking call $op must never run on caller/UI thread",
                    callerThread,
                    thread,
                )
            }
        } finally {
            ioDispatcher.close()
            ioExecutor.shutdownNow()
        }
    }

    @Test
    fun integrationBridgeAdapterEnforcesDualPortGateCommittedAfterCancelAndSessionStateKind() = runBlocking {
        val fakeCleanup = object : PhotosSessionCleanupPort {
            override val isWired: Boolean = true
            override fun inspectSessionStateKind() = PhotosBridgeSessionStateKind.SignedOut
            override fun executeDurableCleanup() = PhotosCleanupOutcome.ConfirmedClean
        }
        val halfWired = PhotosIntegrationBridgeAdapter(
            nativeBridge = UnwiredPhotosNativeBridgePort,
            sessionCleanup = fakeCleanup,
        )
        assertFalse("Half-wired adapter must stay fail-closed", halfWired.isSignInSupported)
        assertEquals(
            PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable),
            halfWired.beginSignIn(PhotosRegion.Global, "u", "p"),
        )

        val signedOutCalls = mutableListOf<Pair<String?, Long?>>()
        var returnCommittedAfterCancel = true
        val fakeNative = object : PhotosNativeBridgePort {
            override val isWired: Boolean = true
            override fun currentSessionStateKind() = PhotosBridgeSessionStateKind.SignedOut

            override suspend fun beginSignIn(
                region: PhotosRegion,
                accountIdentifier: String,
                password: String,
            ): PhotosBridgeResult<PhotosBridgeAuthPayload> {
                val payload = PhotosBridgeAuthPayload.Authenticated(
                    region = region,
                    ownerId = "owner-bridge-1",
                    generation = 7L,
                    displayLabel = null,
                    isSyntheticFixture = false,
                )
                return if (returnCommittedAfterCancel) {
                    PhotosBridgeResult.CommittedAfterCancel(payload)
                } else {
                    PhotosBridgeResult.Success(payload)
                }
            }

            override suspend fun submitTwoFactorCode(
                region: PhotosRegion,
                attemptHandle: PhotosAuthAttemptHandle,
                code: String,
            ) = PhotosBridgeResult.Success(
                PhotosBridgeAuthPayload.Authenticated(region, attemptHandle.ownerId, 7L, null, false),
            )

            override suspend fun cancelSignIn(attemptHandle: PhotosAuthAttemptHandle?) =
                PhotosBridgeResult.Success(Unit)

            override suspend fun signOut(expectedOwnerId: String?, expectedGeneration: Long?): PhotosBridgeResult<Unit> {
                signedOutCalls.add(expectedOwnerId to expectedGeneration)
                return PhotosBridgeResult.Success(Unit)
            }

            override suspend fun loadReadOnlyLibrary(
                region: PhotosRegion,
                expectedOwnerId: String,
                expectedGeneration: Long,
                onProgress: (Float?) -> Unit,
            ) = PhotosBridgeResult.Failure(
                errorCode = PhotosErrorCode.SessionExpired,
                sessionStateKind = PhotosBridgeSessionStateKind.Expired,
            )

            override suspend fun acquireMediaStagingLease(handle: PhotosMediaHandle) =
                PhotosBridgeResult.Success(
                    PhotosMediaStagingLease(
                        leaseId = "lease-1",
                        ownerId = handle.ownerId,
                        generation = handle.generation,
                        handle = handle,
                    ),
                )

            override suspend fun publishStagedMediaWithPermit(lease: PhotosMediaStagingLease) =
                PhotosBridgeResult.Success(
                    PhotosMediaPublishOutcome.Published(
                        lease = lease,
                        cacheKey = "syn-lease-1.png",
                        sizeBytes = 64L,
                    ),
                )

            override suspend fun releaseMediaStagingLease(lease: PhotosMediaStagingLease) =
                PhotosBridgeResult.Success(Unit)
        }

        val wiredAdapter = PhotosIntegrationBridgeAdapter(fakeNative, fakeCleanup)
        assertTrue(wiredAdapter.isSignInSupported)
        assertFalse(wiredAdapter.isDebugFixtureBackend)

        // 1) Explicit BridgeResult.CommittedAfterCancel -> controller must explicitly signOut(owner, gen) + clear!
        val controller = PhotosAppController(scope, wiredAdapter, cache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        controller.setConsentGranted(true)
        controller.startSignIn("syn-u", "syn-p")
        waitUntil { signedOutCalls.contains("owner-bridge-1" to 7L) }
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }

        // 2) Normal Authenticated -> loadReadOnlyLibrary returns SessionStateKind.Expired -> Disconnected + SessionExpired.
        returnCommittedAfterCancel = false
        controller.startSignIn("syn-u", "syn-p")
        waitUntil { controller.uiState.value.authError == PhotosErrorCode.SessionExpired }
        assertEquals(PhotosSessionState.Disconnected, controller.uiState.value.session)
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
    }

    @Test
    fun clientIdPolicyAndJniLoadFrameStatusEnforceStrictFailClosedRules() {
        // clientId: 1..64 ASCII [A-Za-z0-9_-], no truncation, no normalization.
        assertTrue(PhotosBridgeClientIdPolicy.isValid("a"))
        assertTrue(PhotosBridgeClientIdPolicy.isValid("Client_01-AZaz_9"))
        assertTrue(PhotosBridgeClientIdPolicy.isValid("a".repeat(64)))

        val invalidClientIds = listOf(
            "",
            "a".repeat(65),
            " client_1",
            "client_1 ",
            "client.1",
            "client/1",
            "client:1",
            "client@1",
            "клиент_1",
            "client\n1",
        )
        invalidClientIds.forEach { bad ->
            assertFalse("Expected invalid clientId: '$bad'", PhotosBridgeClientIdPolicy.isValid(bad))
            assertTrue(runCatching { PhotosBridgeClientIdPolicy.requireValid(bad) }.isFailure)
        }

        // JNI load frame: READ_FAILED = 0x02; unknown or corrupted/truncated frames fail closed.
        assertEquals(0x02.toByte(), PhotosJniLoadFramePolicy.STATUS_READ_FAILED)
        assertEquals(
            PhotosStartupStorageState.Clean,
            PhotosJniLoadFramePolicy.parseLoadStatusByte(byteArrayOf(0x00)),
        )
        assertEquals(
            PhotosStartupStorageState.RequiresCleanup,
            PhotosJniLoadFramePolicy.parseLoadStatusByte(byteArrayOf(0x01, 0x7A)),
        )
        assertEquals(
            PhotosStartupStorageState.Uncertain,
            PhotosJniLoadFramePolicy.parseLoadStatusByte(byteArrayOf(0x02)),
        )
        assertEquals(
            PhotosStartupStorageState.Uncertain,
            PhotosJniLoadFramePolicy.parseLoadStatusByte(byteArrayOf(0x02, 0x01)),
        )
        assertEquals(
            PhotosStartupStorageState.Uncertain,
            PhotosJniLoadFramePolicy.parseLoadStatusByte(null),
        )
        assertEquals(
            PhotosStartupStorageState.Uncertain,
            PhotosJniLoadFramePolicy.parseLoadStatusByte(byteArrayOf()),
        )
        assertEquals(
            PhotosStartupStorageState.Uncertain,
            PhotosJniLoadFramePolicy.parseLoadStatusByte(byteArrayOf(0x00, 0x01)), // trailing garbage
        )
        assertEquals(
            PhotosStartupStorageState.Uncertain,
            PhotosJniLoadFramePolicy.parseLoadStatusByte(byteArrayOf(0x01)), // truncated present frame
        )
        assertEquals(
            PhotosStartupStorageState.Uncertain,
            PhotosJniLoadFramePolicy.parseLoadStatusByte(byteArrayOf(0x7F)), // unknown tag
        )

        // Owner/session-bound media staging lease enforces owner+generation match with handle.
        val validHandle = PhotosMediaHandle("owner-1", 3L, "tok-1", PhotosMediaVariant.Thumbnail)
        val lease = PhotosMediaStagingLease("lease-1", "owner-1", 3L, validHandle)
        assertEquals(3L, lease.generation)
        assertTrue(
            "Mismatched ownerId on staging lease must fail",
            runCatching { PhotosMediaStagingLease("lease-2", "owner-other", 3L, validHandle) }.isFailure,
        )
        assertTrue(
            "Mismatched generation on staging lease must fail",
            runCatching { PhotosMediaStagingLease("lease-3", "owner-1", 4L, validHandle) }.isFailure,
        )

        // PR #9: initial persistence must be mandatory attempt-bound with valid clientId & matching owner.
        val validAttempt = PhotosAuthAttemptHandle("owner-1", "attempt-1", 0L)
        val validBinding = PhotosInitialPersistenceBinding(validAttempt, "Client_01-AZ")
        assertEquals(0L, validBinding.attemptHandle.generation)
        assertTrue(
            "Invalid clientId in initial persistence binding must fail",
            runCatching { PhotosInitialPersistenceBinding(validAttempt, "bad client!") }.isFailure,
        )
        assertTrue(
            "Owner mismatch between Authenticated payload and initialPersistence binding must fail",
            runCatching {
                PhotosBridgeAuthPayload.Authenticated(
                    region = PhotosRegion.Global,
                    ownerId = "owner-other",
                    generation = 1L,
                    displayLabel = null,
                    initialPersistence = validBinding,
                )
            }.isFailure,
        )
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
        val controller = PhotosAppController(scope, backend, guardedCache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }

        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
        controller.submitTwoFactorCode("123456")
        waitUntil { controller.uiState.value.library is PhotosLibraryState.Ready }
        assertTrue(guardedCache.stats().fileCount > 0)

        allowDelete = false
        controller.confirmLogout()
        waitUntil { controller.uiState.value.session is PhotosSessionState.CleanupPending }

        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.LogoutCleanupFailed),
            controller.uiState.value.session,
        )
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertEquals(PhotosErrorCode.CleanupFailed, controller.uiState.value.authError)

        controller.startSignIn("syn-user-2", "syn-pass-2")
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.LogoutCleanupFailed),
            controller.uiState.value.session,
        )

        controller.retryLogoutCleanup()
        delay(20L)
        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.LogoutCleanupFailed),
            controller.uiState.value.session,
        )

        allowDelete = true
        controller.retryLogoutCleanup()
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        assertNull(controller.uiState.value.authError)
        assertEquals(0, controller.uiState.value.cacheStats.fileCount)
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

        val controller = PhotosAppController(scope, backend, cache, Dispatchers.Unconfined)
        waitUntil { controller.uiState.value.session is PhotosSessionState.CleanupPending }

        assertEquals(
            PhotosSessionState.CleanupPending(PhotosCleanupReason.StartupStorageUncertain),
            controller.uiState.value.session,
        )
        assertEquals(PhotosLibraryState.Disconnected, controller.uiState.value.library)
        assertEquals(PhotosErrorCode.StartupStorageUncertain, controller.uiState.value.authError)

        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        controller.refreshLibrary()
        assertEquals(0, signInCalls)
        assertEquals(0, loadCalls)

        cleanupOutcome = PhotosCleanupOutcome.ConfirmedClean
        controller.retryLogoutCleanup()
        waitUntil { controller.uiState.value.session is PhotosSessionState.Disconnected }
        assertNull(controller.uiState.value.authError)

        controller.startSignIn("syn-user", "syn-pass")
        waitUntil { controller.uiState.value.session is PhotosSessionState.TwoFactorRequired }
        assertEquals(1, signInCalls)
    }

    private suspend fun awaitIgnoringCancellation(gate: CompletableDeferred<Unit>) {
        try {
            gate.await()
        } catch (_: CancellationException) {
            try {
                withContext(NonCancellable) { gate.await() }
            } catch (_: CancellationException) {
                // Deliberately ignore cancellation to simulate post-commit return.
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
        private val onSignOut: (suspend (Long?) -> Unit)? = null,
        private val onLoadLibrary: (() -> Unit)? = null,
    ) : PhotosBackendGateway {
        override val isSignInSupported: Boolean = true
        override val isDebugFixtureBackend: Boolean = true
        private var scenario: PhotosDebugScenario = PhotosDebugScenario.Normal
        private val attemptCounter = AtomicLong(0L)
        private val generationCounter = AtomicLong(0L)
        private var currentAttemptHandle: PhotosAuthAttemptHandle? = null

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
            val attempt = PhotosAuthAttemptHandle(
                ownerId = "syn-test-owner",
                attemptId = "test-attempt-${attemptCounter.incrementAndGet()}",
                generation = generationCounter.get(),
            )
            currentAttemptHandle = attempt
            return PhotosAuthStepResult.TwoFactorChallenge(region, attempt)
        }

        override suspend fun submitTwoFactorCode(
            region: PhotosRegion,
            attemptHandle: PhotosAuthAttemptHandle,
            code: String,
        ): PhotosAuthStepResult {
            delay(10L)
            if (attemptHandle != currentAttemptHandle) {
                return PhotosAuthStepResult.Failure(PhotosErrorCode.StaleAuthAttempt)
            }
            return if (code == "123456") {
                currentAttemptHandle = null
                PhotosAuthStepResult.Authenticated(
                    region = region,
                    ownerId = attemptHandle.ownerId,
                    generation = generationCounter.incrementAndGet(),
                    displayLabel = null,
                    isSyntheticFixture = true,
                )
            } else {
                PhotosAuthStepResult.Failure(PhotosErrorCode.InvalidTwoFactorCode)
            }
        }

        override suspend fun signOut(expectedOwnerId: String?, expectedGeneration: Long?) {
            onSignOut?.invoke(expectedGeneration)
        }

        override suspend fun loadLibrary(
            region: PhotosRegion,
            expectedOwnerId: String,
            expectedGeneration: Long,
            onProgress: (Float?) -> Unit,
        ): PhotosLibraryLoadResult {
            onLoadLibrary?.invoke()
            return when (scenario) {
                PhotosDebugScenario.Empty -> PhotosLibraryLoadResult.Empty
                PhotosDebugScenario.Error -> PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
                PhotosDebugScenario.Offline -> {
                    cache.putReadOnly("syn-test-1.png", byteArrayOf(1, 2, 3))
                    val item = sampleItems().first().copy(isCachedLocally = true)
                    PhotosLibraryLoadResult.Offline(
                        ownerId = expectedOwnerId,
                        generation = expectedGeneration,
                        cachedSnapshot = PhotosLibrarySnapshot(listOf(item), sampleAlbums()),
                    )
                }

                PhotosDebugScenario.SlowLoad -> {
                    onProgress(0.25f)
                    delay(2_000L)
                    PhotosLibraryLoadResult.Success(
                        ownerId = expectedOwnerId,
                        generation = expectedGeneration,
                        snapshot = PhotosLibrarySnapshot(sampleItems(), sampleAlbums()),
                    )
                }

                PhotosDebugScenario.Normal -> {
                    cache.putReadOnly("syn-test-1.png", byteArrayOf(1, 2, 3))
                    PhotosLibraryLoadResult.Success(
                        ownerId = expectedOwnerId,
                        generation = expectedGeneration,
                        snapshot = PhotosLibrarySnapshot(sampleItems(), sampleAlbums()),
                    )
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
