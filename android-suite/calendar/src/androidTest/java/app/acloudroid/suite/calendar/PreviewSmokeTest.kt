package app.acloudroid.suite.calendar
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Rule
import org.junit.Test

class PreviewSmokeTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    @Test fun readOnlyNavigation() {
        ui.onNodeWithText("Open sample calendar").performClick()
        ui.waitUntil(15_000) { ui.onAllNodesWithText("Blueprint sketch").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithText("Blueprint sketch").performScrollTo().performClick()
        ui.onNodeWithText("Calendar: Studio").assertExists()
        ui.onNodeWithText("Back to agenda").performClick()
        ui.onNodeWithText("Next day").performClick()
        ui.waitUntil(15_000) { ui.onAllNodesWithText("Studio open days").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithText("Studio open days").assertExists()
        ui.onNodeWithText("Next day").performClick()
        ui.waitUntil(15_000) { ui.onAllNodesWithText("No events on this day.").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithText("No events on this day.").assertExists()
        ui.onNodeWithText("Sign out").performClick()
        ui.waitUntil(15_000) { ui.onAllNodesWithText("No account is connected.").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithText("No account is connected.").assertExists()
        ui.onNodeWithText("Blueprint sketch").assertDoesNotExist()
    }
    @Test fun recreationDoesNotRestoreSessionOrCalendar() {
        ui.onNodeWithText("Open sample calendar").performClick()
        ui.waitUntil(15_000) { ui.onAllNodesWithText("Blueprint sketch").fetchSemanticsNodes().isNotEmpty() }
        ui.activityRule.scenario.recreate()
        ui.onNodeWithText("No account is connected.").assertExists()
        ui.onNodeWithText("Blueprint sketch").assertDoesNotExist()
        ui.onNodeWithText("Open sample calendar").assertExists()
    }
}
