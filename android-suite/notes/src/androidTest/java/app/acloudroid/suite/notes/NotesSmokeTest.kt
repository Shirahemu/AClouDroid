package app.acloudroid.suite.notes

import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Rule
import org.junit.Test

class NotesSmokeTest {
    @get:Rule val app = createAndroidComposeRule<MainActivity>()
    @Test fun readOnlyJourney() {
        app.onNodeWithText("Workshop").performClick()
        app.onNodeWithText("Rain garden").assertDoesNotExist()
        app.onNodeWithText("Paper study").performScrollTo().performClick()
        app.onNodeWithText("Compare three folds using a square of blue paper.").assertExists()
        app.onNodeWithText("Back to notes").performClick()
        app.onNodeWithText("All folders").performClick()
        app.onNodeWithText("Search notes").performTextInput("fern")
        app.onNodeWithText("Rain garden").assertExists()
        app.onNodeWithText("Paper study").assertDoesNotExist()
    }
}
