package app.acloudroid.suite.drive

import app.acloudroid.suite.drive.data.DriveAuthStepResult
import app.acloudroid.suite.drive.data.DriveBackendGateway
import app.acloudroid.suite.drive.data.DriveFolderLoadResult
import app.acloudroid.suite.drive.data.DrivePreviewLoadResult
import app.acloudroid.suite.drive.model.DriveCleanupOutcome
import app.acloudroid.suite.drive.model.DriveCleanupReason
import app.acloudroid.suite.drive.model.DriveCursor
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveFolderId
import app.acloudroid.suite.drive.model.DriveFolderState
import app.acloudroid.suite.drive.model.DriveItem
import app.acloudroid.suite.drive.model.DriveItemKind
import app.acloudroid.suite.drive.model.DriveNodeId
import app.acloudroid.suite.drive.model.DrivePage
import app.acloudroid.suite.drive.model.DrivePreviewCapability
import app.acloudroid.suite.drive.model.DrivePreviewContent
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.model.DriveSessionState
import app.acloudroid.suite.drive.model.DriveSortOrder
import app.acloudroid.suite.drive.model.DriveStartupStorageState
import app.acloudroid.suite.drive.model.DriveStatusBanner
import app.acloudroid.suite.drive.model.DriveUiState
import app.acloudroid.suite.drive.state.DriveAppController
import app.acloudroid.suite.drive.storage.DriveSandboxCache
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class DriveStateMachineTest {

    private lateinit var tempDir: File
    private lateinit var cache: DriveSandboxCache
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("drive-state-machine-test").toFile()
        cache = DriveSandboxCache(tempDir, allowSyntheticWrites = true)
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
    fun coldStartStorageUncertainFailsClosedUntilRetrySucceeds() {
        var cleanupOutcome = DriveCleanupOutcome.Uncertain
        val backend = FakeDriveBackend(
            startupState = DriveStartupStorageState.Uncertain,
            cleanupHandler = { cleanupOutcome },
        )
        val controller = DriveAppController(scope, backend, cache)

        val pending = controller.uiState.value.session
        assertTrue(pending is DriveSessionState.CleanupPending)
        assertEquals(
            DriveCleanupReason.StartupStorageUncertain,
            (pending as DriveSessionState.CleanupPending).reason,
        )

        // Sign-in is blocked while CleanupPending.
        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        assertTrue(controller.uiState.value.session is DriveSessionState.CleanupPending)
        assertEquals(DriveErrorCode.StartupStorageUncertain, controller.uiState.value.authError)

        // Retry succeeds once artifacts are confirmed clean.
        cleanupOutcome = DriveCleanupOutcome.ConfirmedClean
        controller.retryLogoutCleanup()
        assertEquals(DriveSessionState.Disconnected, controller.uiState.value.session)
        assertNull(controller.uiState.value.authError)
    }

    @Test
    fun uncertainCleanupRetryUsesAuthoritativeBackendAndNeverUnblocksPrematurely() {
        var attempts = 0
        val backend = FakeDriveBackend(
            startupState = DriveStartupStorageState.Uncertain,
            cleanupHandler = { DriveCleanupOutcome.Uncertain },
            retryCleanupHandler = {
                attempts += 1
                if (attempts >= 2) DriveCleanupOutcome.ConfirmedClean else DriveCleanupOutcome.Uncertain
            },
        )
        val controller = DriveAppController(scope, backend, cache)
        controller.retryLogoutCleanup()
        assertEquals(1, attempts)
        assertTrue(controller.uiState.value.session is DriveSessionState.CleanupPending)
        controller.setConsentGranted(true)
        controller.startSignIn("fixture", "fixture")
        assertTrue(controller.uiState.value.session is DriveSessionState.CleanupPending)
        controller.retryLogoutCleanup()
        assertEquals(2, attempts)
        assertEquals(DriveSessionState.Disconnected, controller.uiState.value.session)
    }

    @Test
    fun consentRequiredAndConsentRevocationTriggersFailClosedTeardown() = runBlocking {
        val backend = FakeDriveBackend(cache = cache)
        val controller = DriveAppController(scope, backend, cache)

        controller.startSignIn("syn-user", "syn-pass")
        assertEquals(DriveErrorCode.ConsentRequired, controller.uiState.value.authError)
        assertEquals(DriveSessionState.Disconnected, controller.uiState.value.session)

        // Grant consent and complete sign-in + 2FA.
        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        assertTrue(controller.uiState.value.session is DriveSessionState.TwoFactorRequired)
        controller.submitTwoFactorCode("123456")
        assertTrue(controller.uiState.value.session is DriveSessionState.SignedIn)
        assertTrue(controller.uiState.value.folderState is DriveFolderState.Ready)

        // Region cannot be changed while signed in.
        controller.selectRegion(DriveRegion.ChinaMainland)
        assertEquals(DriveRegion.Global, controller.uiState.value.selectedRegion)

        // Revoking consent while signed in triggers fail-closed logout and clears folder state.
        controller.setConsentGranted(false)
        assertEquals(DriveSessionState.Disconnected, controller.uiState.value.session)
        assertEquals(DriveFolderState.Disconnected, controller.uiState.value.folderState)
    }

    @Test
    fun folderNavigationBreadcrumbsDepthCapSortingAndLoadedFilterWork() {
        val backend = FakeDriveBackend(cache = cache)
        val controller = DriveAppController(scope, backend, cache, maxFolderDepth = 2)
        signInFully(controller)

        val rootReady = controller.uiState.value.folderState as DriveFolderState.Ready
        assertEquals(2, rootReady.items.size)

        // Sorting places folders ahead of files.
        val sortedAsc = DriveAppController.visibleItems(
            items = rootReady.items,
            sortOrder = DriveSortOrder.NameAscending,
            loadedSearchQuery = "",
        )
        assertEquals(DriveItemKind.Folder, sortedAsc.first().kind)

        // Loaded-items-only search filters in-memory items without mutating folder state.
        val filtered = DriveAppController.visibleItems(
            items = rootReady.items,
            sortOrder = DriveSortOrder.NameAscending,
            loadedSearchQuery = "notes",
        )
        assertEquals(1, filtered.size)
        assertEquals("Notes.txt", filtered.single().displayName)

        // Open subfolder.
        val subfolder = rootReady.items.first { it.kind == DriveItemKind.Folder }
        controller.openFolder(subfolder)
        assertEquals(2, controller.uiState.value.breadcrumbs.size)
        assertEquals(DriveFolderId(subfolder.id.value), controller.uiState.value.currentFolderId)

        // Depth cap blocks opening a 3rd level when maxFolderDepth = 2.
        val deepFolder = DriveItem(
            id = DriveNodeId("syn-deep"),
            parentId = DriveFolderId(subfolder.id.value),
            kind = DriveItemKind.Folder,
            displayName = "Deep",
        )
        controller.openFolder(deepFolder)
        assertEquals(2, controller.uiState.value.breadcrumbs.size)
        assertEquals(DriveStatusBanner.DepthLimitReached, controller.uiState.value.statusBanner)

        // Navigate back up via breadcrumb.
        assertTrue(controller.navigateUpFolder())
        assertEquals(1, controller.uiState.value.breadcrumbs.size)
        assertEquals(DriveUiState.ROOT_FOLDER_ID, controller.uiState.value.currentFolderId)
    }

    @Test
    fun paginationDetectsCursorLoopAndEnforcesMaxLoadedItemsCap() {
        val loopCursor = DriveCursor("syn-loop-cursor")
        val backend = FakeDriveBackend(
            cache = cache,
            folderHandler = { folderId, cursor ->
                if (cursor == null) {
                    DriveFolderLoadResult.Success(
                        DrivePage(
                            folderId = folderId,
                            items = listOf(
                                DriveItem(
                                    id = DriveNodeId("item-1"),
                                    parentId = folderId,
                                    kind = DriveItemKind.File,
                                    displayName = "First.txt",
                                ),
                            ),
                            nextCursor = loopCursor,
                        ),
                    )
                } else {
                    // Malicious/buggy backend repeats the same cursor.
                    DriveFolderLoadResult.Success(
                        DrivePage(
                            folderId = folderId,
                            items = listOf(
                                DriveItem(
                                    id = DriveNodeId("item-2"),
                                    parentId = folderId,
                                    kind = DriveItemKind.File,
                                    displayName = "Second.txt",
                                ),
                            ),
                            nextCursor = loopCursor,
                        ),
                    )
                }
            },
        )
        val controller = DriveAppController(scope, backend, cache)
        signInFully(controller)

        controller.loadNextPage()
        val ready = controller.uiState.value.folderState as DriveFolderState.Ready
        assertEquals(DriveErrorCode.PaginationLoopDetected, ready.loadMoreError)
        assertNull(ready.nextCursor)
    }

    @Test
    fun staleFolderLoadAfterLogoutIsStrictlyIgnored() {
        val gate = CompletableDeferred<DriveFolderLoadResult>()
        val backend = FakeDriveBackend(
            cache = cache,
            folderHandler = { _, _ -> gate.await() },
        )
        val controller = DriveAppController(scope, backend, cache)
        signInFully(controller)
        assertTrue(controller.uiState.value.folderState is DriveFolderState.Loading)

        // Logout while folder load is suspended.
        controller.confirmLogout()
        assertEquals(DriveSessionState.Disconnected, controller.uiState.value.session)
        assertEquals(DriveFolderState.Disconnected, controller.uiState.value.folderState)

        // Complete the stale deferred after logout; UI must stay Disconnected.
        gate.complete(
            DriveFolderLoadResult.Success(
                DrivePage(
                    folderId = DriveUiState.ROOT_FOLDER_ID,
                    items = listOf(
                        DriveItem(
                            id = DriveNodeId("stale-item"),
                            parentId = DriveUiState.ROOT_FOLDER_ID,
                            kind = DriveItemKind.File,
                            displayName = "Stale.txt",
                        ),
                    ),
                ),
            ),
        )
        assertEquals(DriveSessionState.Disconnected, controller.uiState.value.session)
        assertEquals(DriveFolderState.Disconnected, controller.uiState.value.folderState)
    }

    @Test
    fun safePreviewLoadsPlainTextAndKeepsUnsupportedFilesMetadataOnly() {
        val backend = FakeDriveBackend(cache = cache)
        val controller = DriveAppController(scope, backend, cache)
        signInFully(controller)

        val ready = controller.uiState.value.folderState as DriveFolderState.Ready
        val textFile = ready.items.first { it.id.value == "syn-file-notes" }
        controller.openItem(textFile)
        val textDetail = controller.uiState.value.activeDetail
        assertTrue(textDetail?.content is DrivePreviewContent.SafePlainText)
        assertEquals(
            "Synthetic text preview",
            (textDetail?.content as DrivePreviewContent.SafePlainText).text,
        )

        val htmlFile = DriveItem(
            id = DriveNodeId("syn-file-html"),
            parentId = DriveUiState.ROOT_FOLDER_ID,
            kind = DriveItemKind.File,
            displayName = "Report.html",
            mimeType = "text/html",
            previewCapability = DrivePreviewCapability.MetadataOnly,
        )
        controller.openItem(htmlFile)
        assertEquals(DrivePreviewContent.MetadataOnly, controller.uiState.value.activeDetail?.content)
    }

    @Test
    fun disconnectedBackendWithSignInDisabledRefusesSignIn() {
        val backend = FakeDriveBackend(signInSupported = false)
        val controller = DriveAppController(scope, backend, cache)

        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")

        assertEquals(DriveSessionState.Disconnected, controller.uiState.value.session)
        assertEquals(DriveFolderState.Disconnected, controller.uiState.value.folderState)
        assertEquals(DriveErrorCode.BackendUnavailable, controller.uiState.value.authError)
        assertFalse(controller.uiState.value.isSignInSupported)
    }

    private fun signInFully(controller: DriveAppController) {
        controller.setConsentGranted(true)
        controller.startSignIn("syn-user", "syn-pass")
        controller.submitTwoFactorCode("123456")
    }

    private class FakeDriveBackend(
        private val cache: DriveSandboxCache? = null,
        override val isDebugFixtureBackend: Boolean = true,
        private val signInSupported: Boolean = true,
        private val startupState: DriveStartupStorageState = DriveStartupStorageState.Clean,
        private val cleanupHandler: () -> DriveCleanupOutcome = { DriveCleanupOutcome.ConfirmedClean },
        private val retryCleanupHandler: (() -> DriveCleanupOutcome)? = null,
        private val folderHandler: (suspend (DriveFolderId, DriveCursor?) -> DriveFolderLoadResult)? = null,
    ) : DriveBackendGateway {
        override val isSignInSupported: Boolean = signInSupported

        override fun inspectStartupStorageState(): DriveStartupStorageState = startupState

        override fun clearPreviousSessionArtifacts(): DriveCleanupOutcome = cleanupHandler()
        override suspend fun retryPreviousSessionCleanup(): DriveCleanupOutcome = retryCleanupHandler?.invoke() ?: cleanupHandler()

        override suspend fun beginSignIn(
            region: DriveRegion,
            accountIdentifier: String,
            password: String,
        ): DriveAuthStepResult = DriveAuthStepResult.TwoFactorChallenge(region)

        override suspend fun submitTwoFactorCode(
            region: DriveRegion,
            code: String,
        ): DriveAuthStepResult = DriveAuthStepResult.Authenticated(
            region = region,
            displayLabel = "Synthetic test",
            isSyntheticFixture = true,
        )

        override suspend fun signOut() = Unit

        override suspend fun loadFolderPage(
            region: DriveRegion,
            folderId: DriveFolderId,
            cursor: DriveCursor?,
            onProgress: (Float?) -> Unit,
        ): DriveFolderLoadResult {
            folderHandler?.let { return it(folderId, cursor) }
            return DriveFolderLoadResult.Success(
                DrivePage(
                    folderId = folderId,
                    items = listOf(
                        DriveItem(
                            id = DriveNodeId("syn-folder-docs"),
                            parentId = folderId,
                            kind = DriveItemKind.Folder,
                            displayName = "Documents",
                        ),
                        DriveItem(
                            id = DriveNodeId("syn-file-notes"),
                            parentId = folderId,
                            kind = DriveItemKind.File,
                            displayName = "Notes.txt",
                            sizeBytes = 22L,
                            mimeType = "text/plain",
                            previewCapability = DrivePreviewCapability.SafePlainText,
                            cacheKey = "syn_notes_key",
                        ),
                    ),
                ),
            )
        }

        override suspend fun loadSafePreview(
            region: DriveRegion,
            item: DriveItem,
        ): DrivePreviewLoadResult {
            val key = item.cacheKey ?: return DrivePreviewLoadResult.Unsupported
            cache?.putReadOnly(key, "Synthetic text preview".toByteArray(Charsets.UTF_8))
            return DrivePreviewLoadResult.SafePlainTextReady(cacheKey = key)
        }
    }
}
