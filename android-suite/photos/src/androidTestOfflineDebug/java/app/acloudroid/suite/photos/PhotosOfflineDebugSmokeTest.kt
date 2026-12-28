package app.acloudroid.suite.photos

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.photos.data.PlatformPhotosBackendFactory
import app.acloudroid.suite.photos.data.SyntheticDebugPhotosBackend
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

/**
 * `offlineDebug` instrumentation smoke test hosted directly on [MainActivity] via
 * [createAndroidComposeRule] (zero `ui-test-manifest` / `ComponentActivity` dependency).
 * Verifies the full Material You synthetic backend flow:
 * consent -> region -> auth -> 2FA -> gallery -> read-only viewer (no SAF export).
 */
@RunWith(AndroidJUnit4::class)
class PhotosOfflineDebugSmokeTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private lateinit var testCacheDir: File
    private lateinit var cache: PhotosSandboxCache
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        testCacheDir = File(context.cacheDir, "photos-offline-debug-smoke-${System.nanoTime()}")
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
    fun syntheticOfflineDebugBackendCompletesReadOnlyGalleryAlbumsAndViewerFlow() {
        val backend = PlatformPhotosBackendFactory.create(cache)
        val controller = PhotosAppController(scope, backend, cache)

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

        composeRule.onNodeWithTag("suite_media_tile_syn-photo-001").performClick()
        composeRule.onNodeWithTag("photos_media_viewer").assertIsDisplayed()
        composeRule.onNodeWithTag("photos_viewer_readonly_badge").assertIsDisplayed()
        composeRule.onNodeWithTag("photos_viewer_export_button").assertDoesNotExist()
    }
}
