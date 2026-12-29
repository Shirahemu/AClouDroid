package app.acloudroid.suite.photos

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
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

    private fun awaitTag(tag: String) {
        composeRule.waitUntil(timeoutMillis = 40_000) {
            composeRule.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test
    fun syntheticOfflineDebugBackendCompletesReadOnlyGalleryAlbumsAndViewerFlow() {
        // Deliberately do not install a harness: exercise MainActivity's actual flavor factory.
        awaitTag("suite_nav_item_account")
        composeRule.onNodeWithTag("suite_nav_item_account").performClick()

        composeRule.onNodeWithTag("photos_consent_switch").performScrollTo().performClick()
        composeRule.onNodeWithTag("photos_auth_account_input").assertDoesNotExist()
        composeRule.onNodeWithTag("photos_auth_password_input").assertDoesNotExist()
        composeRule.onNodeWithTag("photos_auth_submit_button").performScrollTo().performClick()

        awaitTag("photos_2fa_submit_button")
        composeRule.onNodeWithTag("photos_2fa_input")
            .assertDoesNotExist()
        composeRule.onNodeWithTag("photos_2fa_submit_button").performScrollTo().performClick()

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("suite_nav_item_gallery").performClick()
        awaitTag("suite_media_tile_SYNTH-ASSET-0001")
        composeRule.onNodeWithTag("suite_media_grid").assertIsDisplayed()

        composeRule.onNodeWithTag("suite_media_tile_SYNTH-ASSET-0001").performClick()
        awaitTag("photos_media_viewer")
        composeRule.onNodeWithTag("photos_media_viewer").assertIsDisplayed()
        composeRule.onNodeWithTag("photos_viewer_readonly_badge").assertIsDisplayed()
        composeRule.onNodeWithTag("photos_viewer_export_button").assertDoesNotExist()
    }
}
