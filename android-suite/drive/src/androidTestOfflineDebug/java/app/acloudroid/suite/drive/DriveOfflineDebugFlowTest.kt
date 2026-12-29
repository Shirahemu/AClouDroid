package app.acloudroid.suite.drive

import androidx.activity.compose.setContent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToKey
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.drive.data.SyntheticDebugDriveBackend
import app.acloudroid.suite.drive.state.DriveAppController
import app.acloudroid.suite.drive.storage.DriveSandboxCache
import app.acloudroid.suite.drive.ui.DriveAppRoot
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
class DriveOfflineDebugFlowTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private lateinit var testCacheDir: File
    private lateinit var cache: DriveSandboxCache
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        testCacheDir = File(context.cacheDir, "drive-offline-flow-cache-${System.nanoTime()}")
        cache = DriveSandboxCache(testCacheDir, allowSyntheticWrites = true)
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
    fun expandedWidthOfflineDebugSupportsTraversalPaginationDetailsPreviewAndBack() {
        val backend = SyntheticDebugDriveBackend(cache, stepDelayMs = 0L, slowStepDelayMs = 0L)
        val controller = DriveAppController(scope, backend, cache)

        composeRule.activityRule.scenario.onActivity { activity ->
            activity.setContent {
                DriveAppRoot(
                    controller = controller,
                    cache = cache,
                    windowSizeOverride = SuiteWindowSize.Expanded,
                    applyEdgeToEdge = false,
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("suite_navigation_rail").assertIsDisplayed()
        composeRule.onNodeWithTag("suite_nav_item_account").performClick()

        // Grant consent and complete synthetic auth + 2FA.
        composeRule.onNodeWithTag("drive_consent_switch").performScrollTo().performClick()
        composeRule.onNodeWithTag("drive_auth_account_input").performScrollTo().performTextInput("syn-demo")
        composeRule.onNodeWithTag("drive_auth_password_input").performScrollTo().performTextInput("syn-pass")
        composeRule.onNodeWithTag("drive_auth_submit_button").performScrollTo().performClick()

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("drive_2fa_input").performScrollTo()
            .performTextInput(SyntheticDebugDriveBackend.SYNTHETIC_TWO_FACTOR_CODE)
        composeRule.onNodeWithTag("drive_2fa_submit_button").performScrollTo().performClick()

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("suite_nav_item_files").performClick()
        composeRule.onNodeWithTag("drive_files_list").assertIsDisplayed()

        // Load second page via bounded pagination button.
        composeRule.onNodeWithTag("drive_files_list").performScrollToKey("drive_pagination_footer")
        composeRule.onNodeWithTag("drive_load_more_button").performClick()
        composeRule.waitForIdle()

        // Open nested folder and navigate back via root breadcrumb.
        composeRule.onNodeWithTag("drive_files_list").performScrollToKey(SyntheticDebugDriveBackend.FOLDER_PROJECTS_ID.value)
        composeRule.onNodeWithTag("drive_item_${SyntheticDebugDriveBackend.FOLDER_PROJECTS_ID.value}")
            .performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("drive_breadcrumb_1").assertIsDisplayed()
        composeRule.onNodeWithTag("drive_breadcrumb_0").performClick()
        composeRule.waitForIdle()

        // Open safe plain-text preview.
        composeRule.onNodeWithTag("drive_files_list").performScrollToKey(SyntheticDebugDriveBackend.FILE_README_ID)
        composeRule.onNodeWithTag("drive_item_${SyntheticDebugDriveBackend.FILE_README_ID}")
            .performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("drive_detail_screen").assertIsDisplayed()
        composeRule.onNodeWithTag("drive_preview_text").performScrollTo().assertIsDisplayed()
    }
}
