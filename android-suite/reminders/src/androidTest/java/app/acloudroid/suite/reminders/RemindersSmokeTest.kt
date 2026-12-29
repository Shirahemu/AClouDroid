package app.acloudroid.suite.reminders

import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Rule
import org.junit.Test

class RemindersSmokeTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()

    @Test fun noAccountLaunchAndSearch() {
        ui.onNodeWithText("AClouDroid Reminders").assertIsDisplayed()
        ui.onNodeWithText("Search reminder titles").performTextInput("unmatched")
        ui.onNodeWithText("No reminders match these filters.").assertExists()
    }
}
