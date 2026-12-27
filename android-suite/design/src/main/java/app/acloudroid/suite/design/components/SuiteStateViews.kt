package app.acloudroid.suite.design.components

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Inbox
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.R
import app.acloudroid.suite.design.theme.LocalSuiteReducedMotion
import app.acloudroid.suite.design.theme.SuiteSpacing

/**
 * Typed button specification for state views and cards.
 * If [onClick] is `null`, the button is omitted by default to avoid dead controls.
 */
@Immutable
data class SuiteActionButton(
    @param:StringRes val labelRes: Int,
    val onClick: (() -> Unit)?,
    val enabled: Boolean = true,
)

/**
 * Reusable loading state with polite live-region announcements and reduced-motion support.
 */
@Composable
fun SuiteLoadingState(
    modifier: Modifier = Modifier,
    title: String = stringResource(R.string.suite_design_loading_title),
    message: String? = stringResource(R.string.suite_design_loading_message),
    progress: Float? = null,
    onCancel: (() -> Unit)? = null,
    @StringRes cancelLabelRes: Int = R.string.suite_design_loading_cancel,
) {
    val reducedMotion = LocalSuiteReducedMotion.current
    val progressDescription = stringResource(R.string.suite_design_loading_progress_description)

    SuiteCenteredStateContainer(
        modifier = modifier
            .testTag("suite_loading_state")
            .semantics { liveRegion = LiveRegionMode.Polite },
    ) {
        when {
            progress != null -> {
                CircularProgressIndicator(
                    progress = { progress.coerceIn(0f, 1f) },
                    modifier = Modifier
                        .size(44.dp)
                        .semantics { contentDescription = progressDescription },
                )
            }
            reducedMotion -> {
                CircularProgressIndicator(
                    progress = { 0.72f },
                    modifier = Modifier
                        .size(44.dp)
                        .semantics { contentDescription = progressDescription },
                )
            }
            else -> {
                CircularProgressIndicator(
                    modifier = Modifier
                        .size(44.dp)
                        .semantics { contentDescription = progressDescription },
                )
            }
        }
        Spacer(modifier = Modifier.height(SuiteSpacing.md))
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() },
        )
        if (!message.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(SuiteSpacing.xs))
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
        if (onCancel != null) {
            Spacer(modifier = Modifier.height(SuiteSpacing.lg))
            OutlinedButton(
                onClick = onCancel,
                modifier = Modifier.sizeIn(minHeight = SuiteSpacing.minTouchTarget),
            ) {
                Text(text = stringResource(cancelLabelRes))
            }
        }
    }
}

/**
 * Reusable empty state with optional primary and secondary actions.
 */
@Composable
fun SuiteEmptyState(
    modifier: Modifier = Modifier,
    icon: ImageVector = Icons.Rounded.Inbox,
    title: String = stringResource(R.string.suite_design_empty_title),
    message: String = stringResource(R.string.suite_design_empty_message),
    primaryAction: SuiteActionButton? = null,
    secondaryAction: SuiteActionButton? = null,
) {
    SuiteCenteredStateContainer(
        modifier = modifier.testTag("suite_empty_state"),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(48.dp),
        )
        Spacer(modifier = Modifier.height(SuiteSpacing.md))
        Text(
            text = title,
            style = MaterialTheme.typography.titleLarge,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() },
        )
        Spacer(modifier = Modifier.height(SuiteSpacing.xs))
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        SuiteStateActionButtons(
            primaryAction = primaryAction,
            secondaryAction = secondaryAction,
        )
    }
}

/**
 * Actionable error state that pairs an explicit icon and text badge with a sanitized message
 * (never relies on color alone, and never exposes raw exceptions).
 */
@Composable
fun SuiteErrorState(
    modifier: Modifier = Modifier,
    title: String = stringResource(R.string.suite_design_error_title),
    message: String = stringResource(R.string.suite_design_error_message),
    onRetry: (() -> Unit)? = null,
    @StringRes retryLabelRes: Int = R.string.suite_design_error_retry,
    secondaryAction: SuiteActionButton? = null,
) {
    SuiteCenteredStateContainer(
        modifier = modifier
            .testTag("suite_error_state")
            .semantics { liveRegion = LiveRegionMode.Polite },
    ) {
        SuiteStatusBadge(
            icon = Icons.Rounded.ErrorOutline,
            label = stringResource(R.string.suite_design_error_badge),
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer,
        )
        Spacer(modifier = Modifier.height(SuiteSpacing.md))
        Text(
            text = title,
            style = MaterialTheme.typography.titleLarge,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() },
        )
        Spacer(modifier = Modifier.height(SuiteSpacing.xs))
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        SuiteStateActionButtons(
            primaryAction = onRetry?.let {
                SuiteActionButton(labelRes = retryLabelRes, onClick = it)
            },
            secondaryAction = secondaryAction,
        )
    }
}

/**
 * Explicit offline state with dedicated badge, icon, and optional connectivity retry callback.
 */
@Composable
fun SuiteOfflineState(
    modifier: Modifier = Modifier,
    title: String = stringResource(R.string.suite_design_offline_title),
    message: String = stringResource(R.string.suite_design_offline_message),
    onRetry: (() -> Unit)? = null,
    @StringRes retryLabelRes: Int = R.string.suite_design_offline_retry,
    secondaryAction: SuiteActionButton? = null,
) {
    SuiteCenteredStateContainer(
        modifier = modifier
            .testTag("suite_offline_state")
            .semantics { liveRegion = LiveRegionMode.Polite },
    ) {
        SuiteStatusBadge(
            icon = Icons.Rounded.CloudOff,
            label = stringResource(R.string.suite_design_offline_badge),
            containerColor = MaterialTheme.colorScheme.secondaryContainer,
            contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
        )
        Spacer(modifier = Modifier.height(SuiteSpacing.md))
        Text(
            text = title,
            style = MaterialTheme.typography.titleLarge,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() },
        )
        Spacer(modifier = Modifier.height(SuiteSpacing.xs))
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        SuiteStateActionButtons(
            primaryAction = onRetry?.let {
                SuiteActionButton(labelRes = retryLabelRes, onClick = it)
            },
            secondaryAction = secondaryAction,
        )
    }
}

@Composable
internal fun SuiteStatusBadge(
    icon: ImageVector,
    label: String,
    containerColor: Color,
    contentColor: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        color = containerColor,
        contentColor = contentColor,
        shape = MaterialTheme.shapes.small,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = SuiteSpacing.sm, vertical = SuiteSpacing.xs),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
            )
        }
    }
}

@Composable
private fun SuiteCenteredStateContainer(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(SuiteSpacing.lg),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Column(
            modifier = Modifier.widthIn(max = 420.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            content()
        }
    }
}

@Composable
private fun SuiteStateActionButtons(
    primaryAction: SuiteActionButton?,
    secondaryAction: SuiteActionButton?,
) {
    val hasPrimary = primaryAction?.onClick != null
    val hasSecondary = secondaryAction?.onClick != null
    if (!hasPrimary && !hasSecondary) return

    Spacer(modifier = Modifier.height(SuiteSpacing.lg))
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
    ) {
        if (hasPrimary && primaryAction != null) {
            Button(
                onClick = { primaryAction.onClick?.invoke() },
                enabled = primaryAction.enabled,
                modifier = Modifier.sizeIn(minHeight = SuiteSpacing.minTouchTarget),
            ) {
                Text(text = stringResource(primaryAction.labelRes))
            }
        }
        if (hasSecondary && secondaryAction != null) {
            OutlinedButton(
                onClick = { secondaryAction.onClick?.invoke() },
                enabled = secondaryAction.enabled,
                modifier = Modifier.sizeIn(minHeight = SuiteSpacing.minTouchTarget),
            ) {
                Text(text = stringResource(secondaryAction.labelRes))
            }
        }
    }
}
