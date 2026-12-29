package app.acloudroid.suite.notes
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Rule
import org.junit.Test
class NotesSmokeTest {
    @get:Rule val app=createAndroidComposeRule<MainActivity>()
    @Test fun readOnlyNativeJourney(){
        app.onNodeWithText("Open sample notes").performClick()
        app.waitUntil(25000){app.onAllNodesWithText("Workshop").fetchSemanticsNodes().size==1}
        app.onNodeWithText("Workshop").performClick()
        app.onNodeWithText("Paper study").performScrollTo().performClick()
        app.onNodeWithText("Fold!!").assertExists()
        app.onNodeWithText("Back to notes").performClick()
        app.onNodeWithText("Search notes").performTextInput("fold")
        app.onNodeWithText("Paper study").assertExists()
        app.onNodeWithText("Locked note").assertDoesNotExist()
        app.onNodeWithText("Close sample notes").performClick()
        app.onNodeWithText("Paper study").assertDoesNotExist()
        app.waitUntil(25000){app.onAllNodesWithText("Open sample notes").fetchSemanticsNodes().size==1}
    }
}
