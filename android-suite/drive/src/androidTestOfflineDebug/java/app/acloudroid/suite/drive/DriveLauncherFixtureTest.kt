package app.acloudroid.suite.drive

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToKey
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.acloudroid.suite.drive.data.SyntheticDebugDriveBackend
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Uses the manifest activity and real offline factory; no injected controller or content. */
@RunWith(AndroidJUnit4::class)
class DriveLauncherFixtureTest {
    @get:Rule val screen = createAndroidComposeRule<MainActivity>()

    @Test fun coldLaunchShowsLocalFilesAfterSyntheticChallenge() {
        screen.onNodeWithTag("drive_files_disconnected").assertIsDisplayed()
        screen.onNodeWithTag("suite_nav_item_account").performClick()
        screen.onNodeWithTag("drive_consent_switch").performScrollTo().performClick()
        screen.onNodeWithTag("drive_auth_account_input").performScrollTo().performTextInput("syn-demo")
        screen.onNodeWithTag("drive_auth_password_input").performScrollTo().performTextInput("syn-pass")
        screen.onNodeWithTag("drive_auth_submit_button").performScrollTo().performClick()
        screen.waitUntil(10_000) { screen.onAllNodesWithTag("drive_2fa_input").fetchSemanticsNodes().isNotEmpty() }
        screen.onNodeWithTag("drive_2fa_input").performScrollTo().performTextInput(SyntheticDebugDriveBackend.SYNTHETIC_TWO_FACTOR_CODE)
        screen.onNodeWithTag("drive_2fa_submit_button").performScrollTo().performClick()
        screen.waitUntil(10_000) { screen.onAllNodesWithTag("drive_2fa_submit_button").fetchSemanticsNodes().isEmpty() &&
            screen.onAllNodesWithTag("drive_debug_fixture_controls").fetchSemanticsNodes().isNotEmpty() }
        screen.onNodeWithTag("suite_nav_item_files").performClick()
        screen.waitUntil(10_000) { screen.onAllNodesWithTag("drive_files_list").fetchSemanticsNodes().isNotEmpty() }
        val list = screen.onNodeWithTag("drive_files_list")
        list.assertIsDisplayed()
        list.performScrollToKey(SyntheticDebugDriveBackend.FILE_README_ID)
        screen.onNodeWithTag("drive_item_${SyntheticDebugDriveBackend.FILE_README_ID}").performClick()
        screen.waitUntil(10_000) { screen.onAllNodesWithTag("drive_preview_text").fetchSemanticsNodes().isNotEmpty() }
        screen.onNodeWithTag("drive_preview_text").performScrollTo().assertIsDisplayed()
    }
}
