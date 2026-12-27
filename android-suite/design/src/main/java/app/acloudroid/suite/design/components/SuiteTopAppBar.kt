package app.acloudroid.suite.design.components

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TopAppBarScrollBehavior
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import app.acloudroid.suite.design.theme.SuiteSpacing

/**
 * Typed icon action for [SuiteTopAppBar].
 *
 * When [onClick] is `null`, the action is omitted from the bar unless [showDisabledWhenNoCallback]
 * is explicitly set to `true` (in which case it renders disabled with accessible semantics).
 */
@Immutable
data class SuiteIconAction(
    val icon: ImageVector,
    @param:StringRes val contentDescriptionRes: Int,
    val onClick: (() -> Unit)?,
    val enabled: Boolean = true,
    val showDisabledWhenNoCallback: Boolean = false,
)

/**
 * Reusable Material 3 top app bar with heading semantics, minimum 48dp touch targets,
 * large-font overflow safety, and optional navigation/trailing actions.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SuiteTopAppBar(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    navigationAction: SuiteIconAction? = null,
    actions: List<SuiteIconAction> = emptyList(),
    scrollBehavior: TopAppBarScrollBehavior? = null,
) {
    TopAppBar(
        modifier = modifier,
        title = {
            Column(modifier = Modifier.semantics(mergeDescendants = true) { heading() }) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (!subtitle.isNullOrBlank()) {
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        },
        navigationIcon = {
            if (navigationAction != null &&
                (navigationAction.onClick != null || navigationAction.showDisabledWhenNoCallback)
            ) {
                SuiteTopBarIconButton(action = navigationAction)
            }
        },
        actions = {
            actions.forEach { action ->
                if (action.onClick != null || action.showDisabledWhenNoCallback) {
                    SuiteTopBarIconButton(action = action)
                }
            }
        },
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = MaterialTheme.colorScheme.surface,
            scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainer,
            titleContentColor = MaterialTheme.colorScheme.onSurface,
            navigationIconContentColor = MaterialTheme.colorScheme.onSurface,
            actionIconContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
        ),
        scrollBehavior = scrollBehavior,
    )
}

@Composable
private fun SuiteTopBarIconButton(action: SuiteIconAction) {
    val isEnabled = action.enabled && action.onClick != null
    IconButton(
        onClick = { action.onClick?.invoke() },
        enabled = isEnabled,
        modifier = Modifier.sizeIn(
            minWidth = SuiteSpacing.minTouchTarget,
            minHeight = SuiteSpacing.minTouchTarget,
        ),
    ) {
        Icon(
            imageVector = action.icon,
            contentDescription = stringResource(action.contentDescriptionRes),
        )
    }
}
