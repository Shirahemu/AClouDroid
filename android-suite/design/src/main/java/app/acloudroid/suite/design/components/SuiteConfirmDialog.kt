package app.acloudroid.suite.design.components

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import app.acloudroid.suite.design.R
import app.acloudroid.suite.design.theme.SuiteSpacing

/**
 * Confirmation dialog for irreversible or destructive operations (such as deleting files,
 * removing local caches, or disconnecting an account).
 *
 * Uses both a semantic warning badge and error container styling so destructive intent
 * is never communicated by color alone.
 */
@Composable
fun SuiteDestructiveConfirmDialog(
    title: String,
    message: String,
    onConfirm: (() -> Unit)?,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    impactNote: String? = null,
    @StringRes confirmLabelRes: Int = R.string.suite_design_confirm_delete,
    @StringRes cancelLabelRes: Int = R.string.suite_design_confirm_cancel,
    @StringRes warningBadgeRes: Int = R.string.suite_design_confirm_destructive_warning_badge,
    confirmEnabled: Boolean = true,
) {
    AlertDialog(
        modifier = modifier.testTag("suite_destructive_confirm_dialog"),
        onDismissRequest = onDismiss,
        icon = {
            SuiteStatusBadge(
                icon = Icons.Rounded.WarningAmber,
                label = stringResource(warningBadgeRes),
                containerColor = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer,
            )
        },
        title = {
            Text(
                text = title,
                style = MaterialTheme.typography.headlineSmall,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm)) {
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodyMedium,
                )
                if (!impactNote.isNullOrBlank()) {
                    Text(
                        text = impactNote,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        confirmButton = {
            if (onConfirm != null) {
                Button(
                    onClick = onConfirm,
                    enabled = confirmEnabled,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                    modifier = Modifier
                        .testTag("suite_confirm_destructive_button")
                        .sizeIn(minHeight = SuiteSpacing.minTouchTarget),
                ) {
                    Text(text = stringResource(confirmLabelRes))
                }
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier
                    .testTag("suite_confirm_cancel_button")
                    .sizeIn(minHeight = SuiteSpacing.minTouchTarget),
            ) {
                Text(text = stringResource(cancelLabelRes))
            }
        },
    )
}
