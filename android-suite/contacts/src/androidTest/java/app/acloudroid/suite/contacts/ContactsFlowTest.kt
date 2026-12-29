package app.acloudroid.suite.contacts

import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Rule
import org.junit.Test

class ContactsFlowTest {
    @get:Rule val app = createAndroidComposeRule<MainActivity>()
    @Test fun launchAndBrowseOrFailClosed() {
        if (BuildConfig.FLAVOR != "offline" || !BuildConfig.DEBUG) {
            app.onNodeWithText("Disconnected.", substring = true).assertIsDisplayed()
            app.onNodeWithText("Amber Finch").assertDoesNotExist()
            return
        }
        app.waitUntil(15000) { app.onAllNodesWithText("Open sample contacts").fetchSemanticsNodes().isNotEmpty() }
        app.activityRule.scenario.onActivity { activity ->
            org.junit.Assert.assertTrue(activity.window.attributes.flags and android.view.WindowManager.LayoutParams.FLAG_SECURE != 0)
            org.junit.Assert.assertEquals(android.content.pm.PackageManager.PERMISSION_DENIED,
                activity.checkSelfPermission(android.Manifest.permission.INTERNET))
            org.junit.Assert.assertEquals(android.content.pm.PackageManager.PERMISSION_DENIED,
                activity.checkSelfPermission(android.Manifest.permission.READ_CONTACTS))
        }
        app.onNodeWithText("Open sample contacts").performClick()
        app.waitUntil(30000) { app.onAllNodesWithText("Search contacts").fetchSemanticsNodes().isNotEmpty() }
        app.onNodeWithText("All contacts").performClick()
        app.onNodeWithText("Friends").performClick()
        app.onNodeWithText("Cedar Vale").assertDoesNotExist()
        app.onNodeWithText("Search contacts").performTextInput("Brook")
        app.onNodeWithText("Amber Finch").assertDoesNotExist()
        app.onNodeWithText("Brook Reed").performClick()
        app.onNodeWithText("brook@example.invalid").assertIsDisplayed()
        app.onNodeWithText("Back to contacts").performClick()
        app.onNodeWithText("Brook Reed").assertIsDisplayed()
        app.onNodeWithText("Close sample session").performClick()
        app.waitUntil(15000) { app.onAllNodesWithText("Open sample contacts").fetchSemanticsNodes().isNotEmpty() }
        app.onNodeWithText("Brook Reed").assertDoesNotExist()
        app.activityRule.scenario.recreate()
        app.waitUntil(15000) {
            app.onAllNodesWithText("Open sample contacts").fetchSemanticsNodes().isNotEmpty() ||
                app.onAllNodesWithText("Retry cleanup").fetchSemanticsNodes().isNotEmpty()
        }
        if (app.onAllNodesWithText("Retry cleanup").fetchSemanticsNodes().isNotEmpty()) {
            app.onNodeWithText("Retry cleanup").performClick()
            app.waitUntil(15000) { app.onAllNodesWithText("Open sample contacts").fetchSemanticsNodes().isNotEmpty() }
        }
        app.onNodeWithText("Brook Reed").assertDoesNotExist()
        app.onNodeWithText("Open sample contacts").performClick()
        app.waitUntil(30000) { app.onAllNodesWithText("Brook Reed").fetchSemanticsNodes().isNotEmpty() }
        app.activityRule.scenario.moveToState(androidx.lifecycle.Lifecycle.State.CREATED)
        app.activityRule.scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
        app.waitUntil(15000) { app.onAllNodesWithText("Open sample contacts").fetchSemanticsNodes().isNotEmpty() }
        app.onNodeWithText("Brook Reed").assertDoesNotExist()
    }
}
