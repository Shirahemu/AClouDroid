package app.acloudroid.suite.drive.ui

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import app.acloudroid.suite.design.theme.LocalSuiteReducedMotion
import app.acloudroid.suite.design.theme.SuiteSpacing

/** For cards inside an already-scrolling screen: exactly one element owns vertical scrolling. */
@Composable
internal fun DriveInlineStatus(
    title: String,
    message: String,
    loading: Boolean = false,
    @StringRes actionLabel: Int? = null,
    onAction: (() -> Unit)? = null,
) {
    Column(
        modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
        verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
    ) {
        Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
        Text(message, style = MaterialTheme.typography.bodyMedium)
        if (loading && !LocalSuiteReducedMotion.current) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        if (onAction != null && actionLabel != null) {
            OutlinedButton(onClick = onAction) { Text(stringResource(actionLabel)) }
        }
    }
}
