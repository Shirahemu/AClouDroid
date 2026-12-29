package app.acloudroid.suite.photos

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosBackendGateway
import app.acloudroid.suite.photos.data.PhotosIntegrationBridgeAdapter
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.data.UnwiredPhotosNativeBridgePort
import app.acloudroid.suite.photos.data.UnwiredPhotosSessionCleanupPort
import app.acloudroid.suite.photos.model.PhotosAlbum
import app.acloudroid.suite.photos.model.PhotosAuthAttemptHandle
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosMediaType
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.model.PhotosStartupStorageState
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PhotosAppShellTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private lateinit var testCacheDir: File
    private lateinit var cache: PhotosSandboxCache
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        testCacheDir = File(context.cacheDir, "photos-android-test-cache-${System.nanoTime()}")
        cache = PhotosSandboxCache(testCacheDir)
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    }

    @After
    fun tearDown() {
        scope.cancel()
        testCacheDir.walkBottomUp().forEach {
            it.setWritable(true, true)
            it.delete()
        }
    }

    @Test
    fun compactWidthUsesBottomNavigationAndUnwiredShellForbidsFakeLogin() {
        val disconnectedBackend = PhotosIntegrationBridgeAdapter(
            nativeBridge = UnwiredPhotosNativeBridgePort,
            sessionCleanup = UnwiredPhotosSessionCleanupPort,
        )
        val controller = PhotosAppController(scope, disconnectedBackend, cache)

        composeRule.runOnUiThread {
            composeRule.activity.installTestHarness(
                controller = controller,
                cache = cache,
                windowSizeOverride = SuiteWindowSize.Compact,
                applyEdgeToEdge = false,
            )
        }

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("suite_navigation_bar").assertIsDisplayed()
        composeRule.onNodeWithTag("photos_gallery_disconnected").assertIsDisplayed()

        composeRule.onNodeWithTag("suite_nav_item_account").performClick()
        composeRule.onNodeWithTag("photos_release_auth_notice").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("photos_auth_submit_button").assertIsNotEnabled()
    }

    @Test
    fun uncertainColdStartEntersCleanupPendingUiAndShowsRetryControl() {
        val uncertainBackend = object : PhotosBackendGateway {
            override val isSignInSupported: Boolean = false
            override val isDebugFixtureBackend: Boolean = false
            override fun inspectStartupStorageState(): PhotosStartupStorageState =
                PhotosStartupStorageState.Uncertain

            override suspend fun beginSignIn(
                region: PhotosRegion,
                accountIdentifier: String,
                password: String,
            ) = PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)

            override suspend fun submitTwoFactorCode(
                region: PhotosRegion,
                attemptHandle: PhotosAuthAttemptHandle,
                code: String,
            ) = PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)

            override suspend fun signOut(expectedOwnerId: String?, expectedGeneration: Long?) = Unit
            override suspend fun loadLibrary(
                region: PhotosRegion,
                expectedOwnerId: String,
                expectedGeneration: Long,
                onProgress: (Float?) -> Unit,
            ) = PhotosLibraryLoadResult.Disconnected
        }
        val controller = PhotosAppController(scope, uncertainBackend, cache)

        composeRule.runOnUiThread {
            composeRule.activity.installTestHarness(
                controller = controller,
                cache = cache,
                windowSizeOverride = SuiteWindowSize.Compact,
                applyEdgeToEdge = false,
            )
        }

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("suite_nav_item_account").performClick()
        composeRule.onNodeWithTag("photos_retry_cleanup_button").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun expandedWidthUsesNavigationRailAndReadOnlyViewerExcludesSafExport() {
        val fakeBackend = object : PhotosBackendGateway {
            override val isSignInSupported: Boolean = true
            override val isDebugFixtureBackend: Boolean = true

            override suspend fun beginSignIn(
                region: PhotosRegion,
                accountIdentifier: String,
                password: String,
            ) = PhotosAuthStepResult.TwoFactorChallenge(
                region = region,
                attemptHandle = PhotosAuthAttemptHandle(
                    ownerId = "smoke-owner",
                    attemptId = "smoke-attempt-1",
                    generation = 0L,
                ),
            )

            override suspend fun submitTwoFactorCode(
                region: PhotosRegion,
                attemptHandle: PhotosAuthAttemptHandle,
                code: String,
            ) = PhotosAuthStepResult.Authenticated(
                region = region,
                ownerId = attemptHandle.ownerId,
                generation = 1L,
                displayLabel = null,
                isSyntheticFixture = true,
            )

            override suspend fun signOut(expectedOwnerId: String?, expectedGeneration: Long?) = Unit

            override suspend fun loadLibrary(
                region: PhotosRegion,
                expectedOwnerId: String,
                expectedGeneration: Long,
                onProgress: (Float?) -> Unit,
            ): PhotosLibraryLoadResult {
                val item = PhotosMediaItem(
                    id = "syn-smoke-001",
                    displayName = "SYN_SMOKE_001.png",
                    contentDescription = "Synthetic smoke photo",
                    sectionId = "sec-smoke",
                    sectionTitle = "September 2026",
                    capturedLabel = "2026-09-18 09:42",
                    mediaType = PhotosMediaType.Photo,
                    mimeType = "image/png",
                    widthPx = 1000,
                    heightPx = 1000,
                    cacheKey = "syn-smoke-001.png",
                    isCachedLocally = false,
                )
                return PhotosLibraryLoadResult.Success(
                    ownerId = expectedOwnerId,
                    generation = expectedGeneration,
                    snapshot = PhotosLibrarySnapshot(
                        items = listOf(item),
                        albums = listOf(
                            PhotosAlbum(
                                id = "syn-smoke-album",
                                title = "Smoke Album",
                                itemIds = listOf("syn-smoke-001"),
                            ),
                        ),
                    ),
                )
            }
        }
        val controller = PhotosAppController(scope, fakeBackend, cache)

        composeRule.runOnUiThread {
            composeRule.activity.installTestHarness(
                controller = controller,
                cache = cache,
                windowSizeOverride = SuiteWindowSize.Expanded,
                applyEdgeToEdge = false,
            )
        }

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("suite_navigation_rail").assertIsDisplayed()
        composeRule.onNodeWithTag("suite_nav_item_account").performClick()

        composeRule.onNodeWithTag("photos_consent_switch").performScrollTo().performClick()
        if (app.acloudroid.suite.photos.data.PlatformPhotosBackendFactory.previewExample == null) {
            composeRule.onNodeWithTag("photos_auth_account_input").performTextInput("syn-demo")
            composeRule.onNodeWithTag("photos_auth_password_input").performTextInput("syn-pass")
        }
        composeRule.onNodeWithTag("photos_auth_submit_button").performScrollTo().performClick()

        composeRule.waitForIdle()
        if (app.acloudroid.suite.photos.data.PlatformPhotosBackendFactory.previewExample == null) {
            composeRule.onNodeWithTag("photos_2fa_input").performTextInput("123456")
        }
        composeRule.onNodeWithTag("photos_2fa_submit_button").performScrollTo().performClick()

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("suite_nav_item_gallery").performClick()
        composeRule.onNodeWithTag("suite_media_grid").assertIsDisplayed()

        composeRule.onNodeWithTag("suite_media_tile_syn-smoke-001").performClick()
        composeRule.onNodeWithTag("photos_media_viewer").assertIsDisplayed()
        composeRule.onNodeWithTag("photos_viewer_readonly_badge").assertIsDisplayed()
        composeRule.onNodeWithTag("photos_viewer_export_button").assertDoesNotExist()
    }
}
