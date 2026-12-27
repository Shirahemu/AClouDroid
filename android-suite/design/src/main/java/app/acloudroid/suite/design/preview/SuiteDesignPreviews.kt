package app.acloudroid.suite.design.preview

import android.content.res.Configuration
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Collections
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Photo
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.LayoutDirection
import app.acloudroid.suite.design.R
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
import app.acloudroid.suite.design.components.SuiteSectionHeader
import app.acloudroid.suite.design.components.SuiteSwitchCell
import app.acloudroid.suite.design.components.SuiteTopAppBar
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteSpacing
import app.acloudroid.suite.design.theme.SuiteTheme
import app.acloudroid.suite.design.theme.SuiteThemeMode

/**
 * Local synthetic preview fixtures only. Never registered in production runtime.
 */
private fun previewDestinations(): List<SuiteDestination> = listOf(
    SuiteDestination(
        id = "library",
        labelRes = R.string.suite_design_media_grid_description,
        icon = Icons.Rounded.Collections,
    ),
    SuiteDestination(
        id = "folders",
        labelRes = R.string.suite_design_account_section_label,
        icon = Icons.Rounded.Folder,
        badgeCount = 3,
    ),
)

private fun previewMediaSections(): List<SuiteMediaGridSection> = listOf(
    SuiteMediaGridSection(
        id = "sample_group_1",
        headerTitle = "Sample Group A",
        items = listOf(
            SuiteMediaTileState(
                id = "item_1",
                contentDescription = "Sample tile 1",
                isSelected = true,
                selectionMode = true,
                isOfflineAvailable = true,
            ),
            SuiteMediaTileState(
                id = "item_2",
                contentDescription = "Sample video tile 2",
                isVideo = true,
                durationLabel = "0:42",
                selectionMode = true,
            ),
            SuiteMediaTileState(
                id = "item_3",
                contentDescription = "Sample tile 3",
                selectionMode = true,
            ),
            SuiteMediaTileState(
                id = "item_4",
                contentDescription = "Sample tile 4",
                isOfflineAvailable = true,
            ),
        ),
    ),
)

@OptIn(ExperimentalMaterial3Api::class)
@Preview(name = "Compact Light - Shell & Media Grid", widthDp = 360, heightDp = 760, showBackground = true)
@Composable
private fun PreviewCompactLightShell() {
    SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
        SuiteAppShell(
            destinations = previewDestinations(),
            selectedDestinationId = "library",
            onDestinationSelected = {},
            windowSizeOverride = SuiteWindowSize.Compact,
            topBar = {
                SuiteTopAppBar(
                    title = "Preview Gallery",
                    subtitle = "Synthetic local items",
                    navigationAction = SuiteIconAction(
                        icon = Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescriptionRes = R.string.suite_design_nav_back,
                        onClick = {},
                    ),
                    actions = listOf(
                        SuiteIconAction(
                            icon = Icons.Rounded.MoreVert,
                            contentDescriptionRes = R.string.suite_design_nav_more_options,
                            onClick = {},
                        ),
                    ),
                )
            },
        ) { innerPadding ->
            SuiteMediaGrid(
                sections = previewMediaSections(),
                modifier = Modifier.padding(innerPadding),
                onItemClick = {},
                mediaContent = {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(MaterialTheme.colorScheme.surfaceContainerHighest),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Photo,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Preview(
    name = "Compact Dark - Shell & Media Grid",
    widthDp = 360,
    heightDp = 760,
    uiMode = Configuration.UI_MODE_NIGHT_YES,
    showBackground = true,
)
@Composable
private fun PreviewCompactDarkShell() {
    SuiteTheme(themeMode = SuiteThemeMode.Dark, dynamicColor = false) {
        SuiteAppShell(
            destinations = previewDestinations(),
            selectedDestinationId = "library",
            onDestinationSelected = {},
            windowSizeOverride = SuiteWindowSize.Compact,
            topBar = {
                SuiteTopAppBar(title = "Preview Gallery")
            },
        ) { innerPadding ->
            SuiteMediaGrid(
                sections = previewMediaSections(),
                modifier = Modifier.padding(innerPadding),
                onItemClick = {},
                mediaContent = {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(MaterialTheme.colorScheme.surfaceContainerHighest),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Photo,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Preview(name = "Expanded Light - Navigation Rail", widthDp = 900, heightDp = 600, showBackground = true)
@Composable
private fun PreviewExpandedShell() {
    SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
        SuiteAppShell(
            destinations = previewDestinations(),
            selectedDestinationId = "library",
            onDestinationSelected = {},
            windowSizeOverride = SuiteWindowSize.Expanded,
            topBar = {
                SuiteTopAppBar(title = "Expanded Workspace")
            },
        ) { innerPadding ->
            SuiteMediaGrid(
                sections = previewMediaSections(),
                modifier = Modifier.padding(innerPadding),
                onItemClick = {},
                mediaContent = {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(MaterialTheme.colorScheme.surfaceContainerHighest),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Photo,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
            )
        }
    }
}

@Preview(
    name = "Large Font - Account, Cells & States",
    widthDp = 360,
    heightDp = 820,
    fontScale = 1.6f,
    showBackground = true,
)
@Composable
private fun PreviewLargeFontStates() {
    SuiteTheme(
        themeMode = SuiteThemeMode.Light,
        dynamicColor = false,
        contrastMode = SuiteContrastMode.High,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(SuiteSpacing.md),
            verticalArrangement = Arrangement.spacedBy(SuiteSpacing.md),
        ) {
            SuiteAccountStatusCard(
                state = SuiteAccountStatusState.SignedIn(
                    displayLabel = null,
                    regionLabel = "Global",
                    isLocalOnly = true,
                ),
            )
            SuiteSectionHeader(title = "Preferences")
            SuiteListCell(
                headline = "Privacy & local storage",
                supportingText = "Review on-device cache policy",
                leadingIcon = Icons.Rounded.Shield,
                onClick = {},
            )
            SuiteSwitchCell(
                headline = "Offline mode",
                supportingText = "Keep browsing cached items only",
                leadingIcon = Icons.Rounded.Settings,
                checked = true,
                onCheckedChange = {},
            )
            SuiteOfflineState(onRetry = {})
            SuiteErrorState(onRetry = {})
        }
    }
}

@Preview(name = "RTL - Account & Cells", widthDp = 360, heightDp = 640, showBackground = true)
@Composable
private fun PreviewRtlLayout() {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(SuiteSpacing.md),
                verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
            ) {
                SuiteAccountStatusCard(
                    state = SuiteAccountStatusState.SignedOut,
                    action = SuiteActionButton(
                        labelRes = R.string.suite_design_error_retry,
                        onClick = {},
                    ),
                )
                SuiteSwitchCell(
                    headline = "Offline cache",
                    supportingText = "Store recent previews on device",
                    leadingIcon = Icons.Rounded.Settings,
                    checked = false,
                    onCheckedChange = {},
                )
            }
        }
    }
}

@Preview(name = "Destructive Confirmation Dialog", widthDp = 360, heightDp = 500, showBackground = true)
@Composable
private fun PreviewDestructiveDialog() {
    SuiteTheme(themeMode = SuiteThemeMode.Light, dynamicColor = false) {
        SuiteDestructiveConfirmDialog(
            title = "Remove local cache?",
            message = "Cached thumbnails will be removed from this device.",
            impactNote = "You can re-download items later when connected.",
            onConfirm = {},
            onDismiss = {},
        )
    }
}
