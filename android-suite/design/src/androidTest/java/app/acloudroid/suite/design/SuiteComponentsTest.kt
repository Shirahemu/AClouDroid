package app.acloudroid.suite.design

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Collections
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.components.SuiteAccountStatusCard
import app.acloudroid.suite.design.components.SuiteAccountStatusState
import app.acloudroid.suite.design.components.SuiteActionButton
import app.acloudroid.suite.design.components.SuiteAppShell
import app.acloudroid.suite.design.components.SuiteDestination
import app.acloudroid.suite.design.components.SuiteDestructiveConfirmDialog
import app.acloudroid.suite.design.components.SuiteErrorState
import app.acloudroid.suite.design.components.SuiteIconAction
import app.acloudroid.suite.design.components.SuiteListCell
import app.acloudroid.suite.design.components.SuiteMediaGrid
import app.acloudroid.suite.design.components.SuiteMediaGridSection
import app.acloudroid.suite.design.components.SuiteMediaTileState
import app.acloudroid.suite.design.components.SuiteOfflineState
import app.acloudroid.suite.design.components.SuiteSwitchCell
import app.acloudroid.suite.design.components.SuiteTopAppBar
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.design.theme.LocalSuiteThemeConfig
import app.acloudroid.suite.design.theme.SuiteColorSchemeSource
import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteTheme
import app.acloudroid.suite.design.theme.SuiteThemeConfig
import app.acloudroid.suite.design.theme.SuiteThemeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
            badgeCount = 142,
        ),
    )

    @Test
    fun appShellCompactShowsBottomBarFabAndBadgeSemantics() {
        var selectedId = "photos"
        var fabClicks = 0
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteAppShell(
                    destinations = sampleDestinations,
                    selectedDestinationId = selectedId,
                    onDestinationSelected = { selectedId = it.id },
                    windowSizeOverride = SuiteWindowSize.Compact,
                    floatingActionButton = {
                        FloatingActionButton(
                            onClick = { fabClicks++ },
                            modifier = Modifier.testTag("test_scaffold_fab"),
                        ) {
                            Icon(imageVector = Icons.Rounded.Add, contentDescription = "Create")
                        }
                    },
                ) {
                    Box(modifier = Modifier.fillMaxSize())
                }
            }
        }

        composeRule.onNodeWithTag("suite_navigation_bar").assertIsDisplayed()
        composeRule.onNodeWithTag("test_scaffold_fab").assertIsDisplayed().performClick()
        assertEquals(1, fabClicks)

        // Visual badge caps at 99+ while accessibility semantics retains exact count (142).
        composeRule.onNodeWithText("99+").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("142 notifications").assertIsDisplayed()

        composeRule.onNodeWithTag("suite_nav_item_account").performClick()
        assertEquals("account", selectedId)
    }

    @Test
    fun appShellRailKeepsScaffoldFabIndependentOfRailHeader() {
        var fabClicks = 0
        var capturedPadding: PaddingValues? = null
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Dark, dynamicColor = false) {
                SuiteAppShell(
                    destinations = sampleDestinations,
                    selectedDestinationId = "photos",
                    onDestinationSelected = {},
                    windowSizeOverride = SuiteWindowSize.Expanded,
                    railHeader = {
                        Text(text = "Header", modifier = Modifier.testTag("test_rail_header"))
                    },
                    floatingActionButton = {
                        FloatingActionButton(
                            onClick = { fabClicks++ },
                            modifier = Modifier.testTag("test_scaffold_fab"),
                        ) {
                            Icon(imageVector = Icons.Rounded.Add, contentDescription = "Create")
                        }
                    },
                    contentWindowInsets = WindowInsets(left = 16.dp, top = 24.dp, right = 12.dp, bottom = 20.dp),
                ) { innerPadding ->
                    capturedPadding = innerPadding
                    Box(modifier = Modifier.fillMaxSize())
                }
            }
        }

        composeRule.onNodeWithTag("suite_navigation_rail").assertIsDisplayed()
        composeRule.onNodeWithTag("test_rail_header").assertIsDisplayed()
        composeRule.onNodeWithTag("test_scaffold_fab").assertIsDisplayed().performClick()
        assertEquals(1, fabClicks)

        // Start inset is consumed by the rail; content receives top/end/bottom without double start padding.
        assertNotNull(capturedPadding)
        assertEquals(0.dp, capturedPadding!!.calculateLeftPadding(LayoutDirection.Ltr))
        assertEquals(24.dp, capturedPadding!!.calculateTopPadding())
        assertEquals(12.dp, capturedPadding!!.calculateRightPadding(LayoutDirection.Ltr))
        assertEquals(20.dp, capturedPadding!!.calculateBottomPadding())
    }

    @Test
    fun appShellSupportsExplicitRailFloatingActionButtonSlot() {
        var railFabClicks = 0
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteAppShell(
                    destinations = sampleDestinations,
                    selectedDestinationId = "photos",
                    onDestinationSelected = {},
                    windowSizeOverride = SuiteWindowSize.Expanded,
                    floatingActionButton = {
                        FloatingActionButton(
                            onClick = {},
                            modifier = Modifier.testTag("test_scaffold_fab"),
                        ) {
                            Icon(imageVector = Icons.Rounded.Add, contentDescription = "Scaffold FAB")
                        }
                    },
                    railFloatingActionButton = {
                        FloatingActionButton(
                            onClick = { railFabClicks++ },
                            modifier = Modifier.testTag("test_rail_fab"),
                        ) {
                            Icon(imageVector = Icons.Rounded.Add, contentDescription = "Rail FAB")
                        }
                    },
                ) {
                    Box(modifier = Modifier.fillMaxSize())
                }
            }
        }

        composeRule.onNodeWithTag("test_rail_fab").assertIsDisplayed().performClick()
        composeRule.onNodeWithTag("test_scaffold_fab").assertDoesNotExist()
        assertEquals(1, railFabClicks)
    }

    @Test
    fun appShellDisablesNavigationItemsWhenCallbackIsNull() {
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteAppShell(
                    destinations = sampleDestinations,
                    selectedDestinationId = "photos",
                    onDestinationSelected = null,
                    windowSizeOverride = SuiteWindowSize.Compact,
                ) {
                    Box(modifier = Modifier.fillMaxSize())
                }
            }
        }

        composeRule.onNodeWithTag("suite_nav_item_account").assertIsNotEnabled()
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Test
    fun topAppBarHandlesOmittedAndExplicitlyDisabledActions() {
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteTopAppBar(
                    title = "Library",
                    navigationAction = SuiteIconAction(
                        icon = Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescriptionRes = R.string.suite_design_nav_back,
                        onClick = null,
                        showDisabledWhenNoCallback = false,
                    ),
                    actions = listOf(
                        SuiteIconAction(
                            icon = Icons.Rounded.MoreVert,
                            contentDescriptionRes = R.string.suite_design_nav_more_options,
                            onClick = null,
                            showDisabledWhenNoCallback = true,
                        ),
                    ),
                )
            }
        }

        composeRule.onNodeWithText("Library").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("Navigate up").assertDoesNotExist()
        composeRule.onNodeWithContentDescription("More options").assertIsDisplayed().assertIsNotEnabled()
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
    fun destructiveDialogHandlesConfirmCancelAndDisabledState() {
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
    fun destructiveDialogOmitsConfirmButtonWhenCallbackIsNull() {
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteDestructiveConfirmDialog(
                    title = "Delete cache",
                    message = "Unavailable right now.",
                    onConfirm = null,
                    onDismiss = {},
                )
            }
        }

        composeRule.onNodeWithTag("suite_confirm_destructive_button").assertDoesNotExist()
        composeRule.onNodeWithTag("suite_confirm_cancel_button").assertIsDisplayed()
    }

    @Test
    fun accountStatusCardHidesIdentifiersAndOmitsNullAction() {
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteAccountStatusCard(
                    state = SuiteAccountStatusState.SignedIn(displayLabel = null),
                    action = SuiteActionButton(
                        labelRes = R.string.suite_design_error_retry,
                        onClick = null,
                    ),
                )
            }
        }

        composeRule.onNodeWithText("Connected").assertIsDisplayed()
        composeRule.onNodeWithText("Account connected").assertIsDisplayed()
        composeRule.onNodeWithText("Account identifiers are hidden unless explicitly provided by this app.")
            .assertIsDisplayed()
        composeRule.onNodeWithText("Try again").assertDoesNotExist()
    }

    @Test
    fun listAndSwitchCellsRespectNullAndDisabledCallbacks() {
        var toggled = false
        composeRule.setContent {
            SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
                SuiteListCell(
                    headline = "Static info",
                    onClick = null,
                    modifier = Modifier.testTag("static_cell"),
                )
                SuiteSwitchCell(
                    headline = "Offline mode",
                    checked = false,
                    onCheckedChange = null,
                    modifier = Modifier.testTag("disabled_switch"),
                )
            }
        }

        composeRule.onNodeWithTag("static_cell").assertHasNoClickAction()
        composeRule.onNodeWithTag("disabled_switch").assertIsNotEnabled().assertIsOff()
        assertFalse(toggled)
    }

    @Test
    fun switchCellTogglesWhenEnabled() {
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
    fun mediaGridLargeFontRtlAndHighContrastThemeWorkTogether() {
        var clickedId: String? = null
        var capturedConfig: SuiteThemeConfig? = null
        composeRule.setContent {
            val baseDensity = LocalDensity.current
            CompositionLocalProvider(
                LocalLayoutDirection provides LayoutDirection.Rtl,
                LocalDensity provides Density(density = baseDensity.density, fontScale = 2.0f),
            ) {
                SuiteTheme(
                    themeMode = SuiteThemeMode.Light,
                    dynamicColor = true,
                    contrastMode = SuiteContrastMode.High,
                ) {
                    capturedConfig = LocalSuiteThemeConfig.current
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

        assertEquals(SuiteColorSchemeSource.StaticHighContrastLight, capturedConfig?.colorSchemeSource)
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
