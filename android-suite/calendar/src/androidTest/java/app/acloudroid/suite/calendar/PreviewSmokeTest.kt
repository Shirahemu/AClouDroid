package app.acloudroid.suite.calendar
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Rule
import org.junit.Test

class PreviewSmokeTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    @Test fun readOnlyNavigation() {
        ui.onNodeWithText("Blueprint sketch").performScrollTo().performClick()
        ui.onNodeWithText("Calendar: Studio (sample)").assertExists()
        ui.onNodeWithText("Back to agenda").performClick()
        ui.onNodeWithText("Next day").performClick()
        ui.onNodeWithText("Studio open days").assertExists()
        ui.onNodeWithText("Next day").performClick()
        ui.onNodeWithText("No events on this day.").assertExists()
    }
}
