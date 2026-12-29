package app.acloudroid.suite.reminders

import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Rule
import org.junit.Test

class RemindersSmokeTest {
    @get:Rule val ui=createAndroidComposeRule<MainActivity>()
    @Test fun readOnlyNativeSampleAndCleanup(){
        ui.onNodeWithText("AClouDroid Reminders").assertIsDisplayed()
        ui.onNodeWithText("Open offline sample").performClick()
        ui.waitUntil(30_000){ui.onAllNodesWithText("Water plant").fetchSemanticsNodes().isNotEmpty()}
        ui.onNodeWithText("Water plant").performClick()
        ui.onNodeWithText("Back to reminders").assertIsDisplayed().performClick()
        ui.onNodeWithText("Search reminder titles").performTextInput("unmatched")
        ui.onNodeWithText("No reminders match these filters.").assertExists()
        ui.onNodeWithText("Close sample session").performClick()
        ui.waitUntil(30_000){ui.onAllNodesWithText("Open offline sample").fetchSemanticsNodes().isNotEmpty()}
        ui.activityRule.scenario.recreate()
        ui.onNodeWithText("Open offline sample").assertExists()
        ui.onNodeWithText("Water plant").assertDoesNotExist()
    }
}
