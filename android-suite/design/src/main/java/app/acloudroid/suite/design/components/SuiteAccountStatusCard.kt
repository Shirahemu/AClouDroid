package app.acloudroid.suite.design.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material.icons.rounded.PrivacyTip
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import app.acloudroid.suite.design.R
import app.acloudroid.suite.design.theme.SuiteSpacing

/**
 * Typed privacy and account status model supplied by a host app.
 *
 * No exact account identifier (such as an Apple ID or email address) is shown unless
 * explicitly provided by the caller in [SignedIn.displayLabel].
 */
@Immutable
sealed interface SuiteAccountStatusState {
    data object SignedOut : SuiteAccountStatusState

    @Immutable
    data class SignedIn(
        val displayLabel: String? = null,
        val regionLabel: String? = null,
        val syncStatusLabel: String? = null,
        val isLocalOnly: Boolean = false,
    ) : SuiteAccountStatusState

    @Immutable
    data class AttentionRequired(
        val reasonLabel: String? = null,
    ) : SuiteAccountStatusState
}

/**
 * Displays privacy-preserving account connection status without fabricating identifiers
 * or implying active iCloud synchronization unless explicitly described by the caller.
 */
@Composable
fun SuiteAccountStatusCard(
    state: SuiteAccountStatusState,
    modifier: Modifier = Modifier,
    action: SuiteActionButton? = null,
) {
    val badgeIcon = when (state) {
        is SuiteAccountStatusState.SignedOut -> Icons.Rounded.AccountCircle
        is SuiteAccountStatusState.SignedIn -> {
            if (state.isLocalOnly) Icons.Rounded.PrivacyTip else Icons.Rounded.VerifiedUser
        }
        is SuiteAccountStatusState.AttentionRequired -> Icons.Rounded.GppMaybe
    }
    val badgeLabel = when (state) {
        is SuiteAccountStatusState.SignedOut ->
            stringResource(R.string.suite_design_account_signed_out_badge)
        is SuiteAccountStatusState.SignedIn -> {
            if (state.isLocalOnly) {
                stringResource(R.string.suite_design_account_local_only_badge)
            } else {
                stringResource(R.string.suite_design_account_signed_in_badge)
            }
        }
        is SuiteAccountStatusState.AttentionRequired ->
            stringResource(R.string.suite_design_account_attention_badge)
    }
    val badgeContainerColor = when (state) {
        is SuiteAccountStatusState.SignedOut -> MaterialTheme.colorScheme.surfaceContainerHigh
        is SuiteAccountStatusState.SignedIn -> {
            if (state.isLocalOnly) {
                MaterialTheme.colorScheme.secondaryContainer
            } else {
                MaterialTheme.colorScheme.primaryContainer
            }
        }
        is SuiteAccountStatusState.AttentionRequired -> MaterialTheme.colorScheme.errorContainer
    }
    val badgeContentColor = when (state) {
        is SuiteAccountStatusState.SignedOut -> MaterialTheme.colorScheme.onSurfaceVariant
        is SuiteAccountStatusState.SignedIn -> {
            if (state.isLocalOnly) {
                MaterialTheme.colorScheme.onSecondaryContainer
            } else {
                MaterialTheme.colorScheme.onPrimaryContainer
            }
        }
        is SuiteAccountStatusState.AttentionRequired -> MaterialTheme.colorScheme.onErrorContainer
    }

    val title = when (state) {
        is SuiteAccountStatusState.SignedOut ->
            stringResource(R.string.suite_design_account_signed_out_title)
        is SuiteAccountStatusState.SignedIn -> when {
            !state.displayLabel.isNullOrBlank() -> state.displayLabel
            state.isLocalOnly -> stringResource(R.string.suite_design_account_local_only_title)
            else -> stringResource(R.string.suite_design_account_signed_in_title)
        }
        is SuiteAccountStatusState.AttentionRequired ->
            stringResource(R.string.suite_design_account_attention_title)
    }

    val supportingMessage = when (state) {
        is SuiteAccountStatusState.SignedOut ->
            stringResource(R.string.suite_design_account_signed_out_message)
        is SuiteAccountStatusState.SignedIn -> when {
            !state.syncStatusLabel.isNullOrBlank() -> state.syncStatusLabel
            state.isLocalOnly -> stringResource(R.string.suite_design_account_local_only_message)
            else -> stringResource(R.string.suite_design_account_privacy_note)
        }
        is SuiteAccountStatusState.AttentionRequired ->
            state.reasonLabel?.takeIf { it.isNotBlank() }
                ?: stringResource(R.string.suite_design_account_attention_message)
    }

    OutlinedCard(
        modifier = modifier
            .fillMaxWidth()
            .testTag("suite_account_status_card"),
        shape = MaterialTheme.shapes.large,
    ) {
        Column(
            modifier = Modifier.padding(SuiteSpacing.md),
            verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
        ) {
            Text(
                text = stringResource(R.string.suite_design_account_section_label),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.semantics { heading() },
            )
            SuiteStatusBadge(
                icon = badgeIcon,
                label = badgeLabel,
                containerColor = badgeContainerColor,
                contentColor = badgeContentColor,
            )
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
            )
            if (state is SuiteAccountStatusState.SignedIn && !state.regionLabel.isNullOrBlank()) {
                Text(
                    text = stringResource(
                        R.string.suite_design_account_region_prefix,
                        state.regionLabel,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                text = supportingMessage,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (action?.onClick != null) {
                Button(
                    onClick = { action.onClick.invoke() },
                    enabled = action.enabled,
                    modifier = Modifier.sizeIn(minHeight = SuiteSpacing.minTouchTarget),
                ) {
                    Text(text = stringResource(action.labelRes))
                }
            }
        }
    }
}
