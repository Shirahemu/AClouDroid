package app.acloudroid.suite.design.components

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import app.acloudroid.suite.design.R

/**
 * Typed navigation destination rendered by [SuiteAppShell].
 */
@Immutable
data class SuiteDestination(
    val id: String,
    @param:StringRes val labelRes: Int,
    @param:StringRes val contentDescriptionRes: Int? = null,
    val icon: ImageVector,
    val selectedIcon: ImageVector = icon,
    val badgeCount: Int? = null,
)

/**
 * Responsive application shell shared by Photos, Drive, Notes, Calendar, Contacts, and Reminders.
 *
 * Automatically switches between a bottom [NavigationBar] on compact widths (< 600dp) and a
 * side [NavigationRail] on medium/expanded widths (>= 600dp) whenever at least two destinations
 * are provided. Receives all state and callbacks from the host app without owning navigation
 * backstacks or business logic.
 */
@Composable
fun SuiteAppShell(
    destinations: List<SuiteDestination>,
    selectedDestinationId: String?,
    onDestinationSelected: ((SuiteDestination) -> Unit)?,
    modifier: Modifier = Modifier,
    windowSizeOverride: SuiteWindowSize? = null,
    topBar: @Composable () -> Unit = {},
    floatingActionButton: @Composable () -> Unit = {},
    snackbarHost: @Composable () -> Unit = {},
    railHeader: @Composable (() -> Unit)? = null,
    contentWindowInsets: WindowInsets = WindowInsets.safeDrawing,
    content: @Composable (PaddingValues) -> Unit,
) {
    BoxWithConstraints(modifier = modifier.fillMaxSize()) {
        val effectiveWidthDp = when (windowSizeOverride) {
            SuiteWindowSize.Compact -> 360
            SuiteWindowSize.Medium -> SuiteLayoutPolicy.MEDIUM_MIN_WIDTH_DP
            SuiteWindowSize.Expanded -> SuiteLayoutPolicy.EXPANDED_MIN_WIDTH_DP
            null -> maxWidth.value.toInt()
        }
        val navigationType = SuiteLayoutPolicy.resolveNavigationType(
            widthDp = effectiveWidthDp,
            destinationCount = destinations.size,
        )

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            topBar = topBar,
            bottomBar = {
                if (navigationType == SuiteNavigationType.BottomBar) {
                    SuiteBottomNavigationBar(
                        destinations = destinations,
                        selectedDestinationId = selectedDestinationId,
                        onDestinationSelected = onDestinationSelected,
                    )
                }
            },
            floatingActionButton = {
                if (navigationType != SuiteNavigationType.NavigationRail || railHeader == null) {
                    floatingActionButton()
                }
            },
            snackbarHost = snackbarHost,
            contentWindowInsets = contentWindowInsets,
            containerColor = MaterialTheme.colorScheme.background,
            contentColor = MaterialTheme.colorScheme.onBackground,
        ) { innerPadding ->
            if (navigationType == SuiteNavigationType.NavigationRail) {
                Row(modifier = Modifier.fillMaxSize()) {
                    SuiteSideNavigationRail(
                        destinations = destinations,
                        selectedDestinationId = selectedDestinationId,
                        onDestinationSelected = onDestinationSelected,
                        header = railHeader,
                        modifier = Modifier
                            .fillMaxHeight()
                            .padding(
                                top = innerPadding.calculateTopPadding(),
                                bottom = innerPadding.calculateBottomPadding(),
                            ),
                    )
                    Box(modifier = Modifier.weight(1f).fillMaxHeight()) {
                        content(innerPadding)
                    }
                }
            } else {
                content(innerPadding)
            }
        }
    }
}

@Composable
private fun SuiteBottomNavigationBar(
    destinations: List<SuiteDestination>,
    selectedDestinationId: String?,
    onDestinationSelected: ((SuiteDestination) -> Unit)?,
) {
    NavigationBar(
        modifier = Modifier.testTag("suite_navigation_bar"),
    ) {
        destinations.forEach { destination ->
            val selected = destination.id == selectedDestinationId
            val label = stringResource(destination.labelRes)
            val description = destination.contentDescriptionRes?.let { stringResource(it) } ?: label
            NavigationBarItem(
                modifier = Modifier
                    .testTag("suite_nav_item_${destination.id}")
                    .semantics { contentDescription = description },
                selected = selected,
                enabled = onDestinationSelected != null,
                onClick = { onDestinationSelected?.invoke(destination) },
                icon = {
                    SuiteDestinationIcon(
                        destination = destination,
                        selected = selected,
                    )
                },
                label = {
                    Text(
                        text = label,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                },
                alwaysShowLabel = true,
            )
        }
    }
}

@Composable
private fun SuiteSideNavigationRail(
    destinations: List<SuiteDestination>,
    selectedDestinationId: String?,
    onDestinationSelected: ((SuiteDestination) -> Unit)?,
    header: @Composable (() -> Unit)?,
    modifier: Modifier = Modifier,
) {
    NavigationRail(
        modifier = modifier.testTag("suite_navigation_rail"),
        header = header?.let { { it() } },
    ) {
        Spacer(modifier = Modifier.weight(0.1f, fill = false))
        destinations.forEach { destination ->
            val selected = destination.id == selectedDestinationId
            val label = stringResource(destination.labelRes)
            val description = destination.contentDescriptionRes?.let { stringResource(it) } ?: label
            NavigationRailItem(
                modifier = Modifier
                    .testTag("suite_nav_item_${destination.id}")
                    .semantics { contentDescription = description },
                selected = selected,
                enabled = onDestinationSelected != null,
                onClick = { onDestinationSelected?.invoke(destination) },
                icon = {
                    SuiteDestinationIcon(
                        destination = destination,
                        selected = selected,
                    )
                },
                label = {
                    Text(
                        text = label,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                },
                alwaysShowLabel = true,
            )
        }
    }
}

@Composable
private fun SuiteDestinationIcon(
    destination: SuiteDestination,
    selected: Boolean,
) {
    val count = destination.badgeCount?.takeIf { it > 0 }
    val iconVector = if (selected) destination.selectedIcon else destination.icon
    if (count != null) {
        val badgeText = if (count > 99) "99+" else count.toString()
        val badgeDescription = if (count > 99) {
            stringResource(R.string.suite_design_nav_badge_overflow)
        } else {
            stringResource(R.string.suite_design_nav_badge_count, count)
        }
        BadgedBox(
            badge = {
                Badge(
                    modifier = Modifier.semantics {
                        contentDescription = badgeDescription
                    },
                ) {
                    Text(text = badgeText)
                }
            },
        ) {
            Icon(imageVector = iconVector, contentDescription = null)
        }
    } else {
        Icon(imageVector = iconVector, contentDescription = null)
    }
}
