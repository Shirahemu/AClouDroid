package app.acloudroid.suite.photos

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosBackendGateway
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.data.SyntheticDebugPhotosBackend
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import app.acloudroid.suite.photos.ui.PhotosAppRoot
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
    val composeRule = createComposeRule()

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
    fun compactWidthUsesBottomNavigationAndDisconnectedReleaseForbidsFakeLogin() {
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

        composeRule.setContent {
            PhotosAppRoot(
                controller = controller,
                cache = cache,
                windowSizeOverride = SuiteWindowSize.Compact,
                applyEdgeToEdge = false,
            )
        }

        composeRule.onNodeWithTag("suite_navigation_bar").assertIsDisplayed()
        composeRule.onNodeWithTag("photos_gallery_disconnected").assertIsDisplayed()

        composeRule.onNodeWithTag("suite_nav_item_account").performClick()
        composeRule.onNodeWithTag("photos_release_auth_notice").assertIsDisplayed()
        composeRule.onNodeWithTag("photos_auth_submit_button").assertIsNotEnabled()
    }

    @Test
    fun expandedWidthUsesNavigationRailAndDebugFixtureOpensGalleryViewerAndAlbums() {
        val backend = SyntheticDebugPhotosBackend(cache, stepDelayMs = 0L, slowStepDelayMs = 50L)
        val controller = PhotosAppController(scope, backend, cache)

        composeRule.setContent {
            PhotosAppRoot(
                controller = controller,
                cache = cache,
                windowSizeOverride = SuiteWindowSize.Expanded,
                applyEdgeToEdge = false,
            )
        }

        composeRule.onNodeWithTag("suite_navigation_rail").assertIsDisplayed()
        composeRule.onNodeWithTag("suite_nav_item_account").performClick()

        // Grant consent and complete synthetic auth + 2FA.
        composeRule.onNodeWithTag("photos_consent_switch").performClick()
        composeRule.onNodeWithTag("photos_auth_account_input").performTextInput("syn-demo")
        composeRule.onNodeWithTag("photos_auth_password_input").performTextInput("syn-pass")
        composeRule.onNodeWithTag("photos_auth_submit_button").performClick()

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("photos_2fa_input")
            .performTextInput(SyntheticDebugPhotosBackend.SYNTHETIC_TWO_FACTOR_CODE)
        composeRule.onNodeWithTag("photos_2fa_submit_button").performClick()

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("suite_nav_item_gallery").performClick()
        composeRule.onNodeWithTag("suite_media_grid").assertIsDisplayed()

        // Open media viewer from first synthetic tile.
        composeRule.onNodeWithTag("suite_media_tile_syn-photo-001").performClick()
        composeRule.onNodeWithTag("photos_media_viewer").assertIsDisplayed()
    }
}
