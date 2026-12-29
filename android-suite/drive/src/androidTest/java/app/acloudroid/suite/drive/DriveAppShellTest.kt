package app.acloudroid.suite.drive

import androidx.activity.compose.setContent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.drive.data.DriveAuthStepResult
import app.acloudroid.suite.drive.data.DriveBackendGateway
import app.acloudroid.suite.drive.data.DriveFolderLoadResult
import app.acloudroid.suite.drive.data.DrivePreviewLoadResult
import app.acloudroid.suite.drive.model.DriveCursor
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveFolderId
import app.acloudroid.suite.drive.model.DriveItem
import app.acloudroid.suite.drive.model.DriveRegion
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
class DriveAppShellTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private lateinit var testCacheDir: File
    private lateinit var cache: DriveSandboxCache
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        testCacheDir = File(context.cacheDir, "drive-android-test-cache-${System.nanoTime()}")
        cache = DriveSandboxCache(testCacheDir)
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
    fun compactWidthUsesBottomNavigationAndDisconnectedBackendDisablesSignIn() {
        val disconnectedBackend = object : DriveBackendGateway {
            override val isDebugFixtureBackend: Boolean = false
            override val isSignInSupported: Boolean = false

            override suspend fun beginSignIn(
                region: DriveRegion,
                accountIdentifier: String,
                password: String,
            ) = DriveAuthStepResult.Failure(DriveErrorCode.BackendUnavailable)

            override suspend fun submitTwoFactorCode(
                region: DriveRegion,
                code: String,
            ) = DriveAuthStepResult.Failure(DriveErrorCode.BackendUnavailable)

            override suspend fun signOut() = Unit

            override suspend fun loadFolderPage(
                region: DriveRegion,
                folderId: DriveFolderId,
                cursor: DriveCursor?,
                onProgress: (Float?) -> Unit,
            ) = DriveFolderLoadResult.Disconnected

            override suspend fun loadSafePreview(
                region: DriveRegion,
                item: DriveItem,
            ) = DrivePreviewLoadResult.Failure(DriveErrorCode.BackendUnavailable)
        }

        val controller = DriveAppController(scope, disconnectedBackend, cache)
        composeRule.activityRule.scenario.onActivity { activity ->
            activity.setContent {
                DriveAppRoot(
                    controller = controller,
                    cache = cache,
                    windowSizeOverride = SuiteWindowSize.Compact,
                    applyEdgeToEdge = false,
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("suite_navigation_bar").assertIsDisplayed()
        composeRule.onNodeWithTag("drive_files_disconnected").assertIsDisplayed()

        composeRule.onNodeWithTag("suite_nav_item_account").performClick()
        composeRule.onNodeWithTag("drive_disabled_auth_notice").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("drive_auth_submit_button").assertIsNotEnabled()
    }
}
