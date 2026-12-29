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
        app.onNodeWithText("Search contacts").performTextInput("Brook")
        app.onNodeWithText("Amber Finch").assertDoesNotExist()
        app.onNodeWithText("Brook Reed").performClick()
        app.onNodeWithText("brook@example.invalid").assertIsDisplayed()
        app.onNodeWithText("Back to contacts").performClick()
        app.onNodeWithText("Brook Reed").assertIsDisplayed()
    }
}
