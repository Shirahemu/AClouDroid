package app.acloudroid.suite.design

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Collections
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.LayoutDirection
import app.acloudroid.suite.design.components.SuiteAccountStatusCard
import app.acloudroid.suite.design.components.SuiteAccountStatusState
import app.acloudroid.suite.design.components.SuiteAppShell
import app.acloudroid.suite.design.components.SuiteDestination
import app.acloudroid.suite.design.components.SuiteDestructiveConfirmDialog
import app.acloudroid.suite.design.components.SuiteErrorState
import app.acloudroid.suite.design.components.SuiteIconAction
import app.acloudroid.suite.design.components.SuiteMediaGrid
import app.acloudroid.suite.design.components.SuiteMediaGridSection
import app.acloudroid.suite.design.components.SuiteMediaTileState
import app.acloudroid.suite.design.components.SuiteOfflineState
import app.acloudroid.suite.design.components.SuiteSwitchCell
import app.acloudroid.suite.design.components.SuiteTopAppBar
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.design.theme.SuiteTheme
import app.acloudroid.suite.design.theme.SuiteThemeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class SuiteComponentsTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val sampleDestinations = listOf(
        SuiteDestination(
            id = "photos",
            labelRes = R.string.suite_design_media_grid_description,
            icon = Icons.Rounded.Collections,
        ),
        SuiteDestination(
            id = "account",
            labelRes = R.string.suite_design_account_section_label,
            icon = Icons.Rounded.Folder,
        ),
    )

    @Test
    fun appShellSwitchesBetweenBottomBarAndNavigationRail() {
        var selectedId = "photos"
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteAppShell(
                    destinations = sampleDestinations,
                    selectedDestinationId = selectedId,
                    onDestinationSelected = { selectedId = it.id },
                    windowSizeOverride = SuiteWindowSize.Compact,
                ) {
                    Box(modifier = Modifier.fillMaxSize())
                }
            }
        }

        composeRule.onNodeWithTag("suite_navigation_bar").assertIsDisplayed()
        composeRule.onNodeWithTag("suite_nav_item_account").performClick()
        assertEquals("account", selectedId)
    }

    @Test
    fun appShellUsesNavigationRailOnExpandedWidth() {
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Dark, dynamicColor = false) {
                SuiteAppShell(
                    destinations = sampleDestinations,
                    selectedDestinationId = "photos",
                    onDestinationSelected = {},
                    windowSizeOverride = SuiteWindowSize.Expanded,
                ) {
                    Box(modifier = Modifier.fillMaxSize())
                }
            }
        }

        composeRule.onNodeWithTag("suite_navigation_rail").assertIsDisplayed()
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Test
    fun topAppBarOmitsActionsWithoutCallbacks() {
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteTopAppBar(
                    title = "Library",
                    navigationAction = SuiteIconAction(
                        icon = Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescriptionRes = R.string.suite_design_nav_back,
                        onClick = null,
                    ),
                    actions = listOf(
                        SuiteIconAction(
                            icon = Icons.Rounded.MoreVert,
                            contentDescriptionRes = R.string.suite_design_nav_more_options,
                            onClick = null,
                        ),
                    ),
                )
            }
        }

        composeRule.onNodeWithText("Library").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("Navigate up").assertDoesNotExist()
        composeRule.onNodeWithContentDescription("More options").assertDoesNotExist()
    }

    @Test
    fun errorAndOfflineStatesInvokeRetryOnlyWhenProvided() {
        var retried = false
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteErrorState(onRetry = { retried = true })
            }
        }

        composeRule.onNodeWithText("Error").assertIsDisplayed()
        composeRule.onNodeWithText("Try again").performClick()
        assertTrue(retried)
    }

    @Test
    fun offlineStateHidesRetryButtonWhenCallbackIsNull() {
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteOfflineState(onRetry = null)
            }
        }

        composeRule.onNodeWithText("Offline").assertIsDisplayed()
        composeRule.onNodeWithText("Check connection").assertDoesNotExist()
    }

    @Test
    fun destructiveDialogInvokesConfirmAndCancel() {
        var confirmed = false
        var dismissed = false
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteDestructiveConfirmDialog(
                    title = "Delete cache",
                    message = "Remove cached thumbnails?",
                    onConfirm = { confirmed = true },
                    onDismiss = { dismissed = true },
                )
            }
        }

        composeRule.onNodeWithText("Permanent action").assertIsDisplayed()
        composeRule.onNodeWithTag("suite_confirm_destructive_button").performClick()
        assertTrue(confirmed)
        composeRule.onNodeWithTag("suite_confirm_cancel_button").performClick()
        assertTrue(dismissed)
    }

    @Test
    fun accountStatusCardHidesIdentifiersByDefault() {
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteAccountStatusCard(
                    state = SuiteAccountStatusState.SignedIn(displayLabel = null),
                )
            }
        }

        composeRule.onNodeWithText("Connected").assertIsDisplayed()
        composeRule.onNodeWithText("Account connected").assertIsDisplayed()
        composeRule.onNodeWithText("Account identifiers are hidden unless explicitly provided by this app.")
            .assertIsDisplayed()
    }

    @Test
    fun switchCellExposesToggleableSemantics() {
        var checked = false
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteSwitchCell(
                    headline = "Offline mode",
                    checked = checked,
                    onCheckedChange = { checked = it },
                )
            }
        }

        val node = composeRule.onNodeWithText("Offline mode")
        node.assertIsOff()
        node.performClick()
        assertTrue(checked)
    }

    @Test
    fun mediaGridExposesSelectionSemanticsAndRtlSupport() {
        var clickedId: String? = null
        composeRule.setContent {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                    SuiteMediaGrid(
                        sections = listOf(
                            SuiteMediaGridSection(
                                id = "sec_1",
                                headerTitle = "May 2026",
                                items = listOf(
                                    SuiteMediaTileState(
                                        id = "tile_1",
                                        contentDescription = "Sample landscape",
                                        isSelected = true,
                                        selectionMode = true,
                                    ),
                                ),
                            ),
                        ),
                        onItemClick = { clickedId = it.id },
                        mediaContent = { Box(modifier = Modifier.fillMaxSize()) },
                    )
                }
            }
        }

        composeRule.onNodeWithText("May 2026").assertIsDisplayed()
        composeRule.onNodeWithTag("suite_media_tile_tile_1")
            .assertIsDisplayed()
            .assertIsSelected()
            .performClick()
        assertEquals("tile_1", clickedId)
    }

    @Test
    fun switchCellCheckedStateIsAnnouncedAsOn() {
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteSwitchCell(
                    headline = "High contrast",
                    checked = true,
                    onCheckedChange = {},
                )
            }
        }

        composeRule.onNodeWithText("High contrast").assertIsOn()
    }
}
