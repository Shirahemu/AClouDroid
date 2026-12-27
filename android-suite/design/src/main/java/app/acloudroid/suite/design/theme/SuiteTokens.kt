package app.acloudroid.suite.design.theme

import android.content.Context
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Spacing and accessibility geometry tokens.
 */
object SuiteSpacing {
    val xxs: Dp = 4.dp
    val xs: Dp = 8.dp
    val sm: Dp = 12.dp
    val md: Dp = 16.dp
    val lg: Dp = 24.dp
    val xl: Dp = 32.dp

    /** Minimum interactive touch target recommended by Android Accessibility guidelines. */
    val minTouchTarget: Dp = 48.dp

    /** Standard minimum height for single-line interactive list cells. */
    val minListCellHeight: Dp = 56.dp
}

/**
 * Immutable snapshot of the resolved theme configuration exposed via [LocalSuiteThemeConfig].
 */
@Immutable
data class SuiteThemeConfig(
    val isDarkTheme: Boolean,
    val colorSchemeSource: SuiteColorSchemeSource,
    val contrastMode: SuiteContrastMode,
    val reducedMotion: Boolean,
)

val LocalSuiteReducedMotion = compositionLocalOf { false }

val LocalSuiteThemeConfig = compositionLocalOf {
    SuiteThemeConfig(
        isDarkTheme = false,
        colorSchemeSource = SuiteColorSchemeSource.StaticLight,
        contrastMode = SuiteContrastMode.Standard,
        reducedMotion = false,
    )
}

/**
 * Reads the Android system animator duration scale to detect reduced-motion preference.
 * Returns `false` if unavailable (e.g., in previews or restricted test environments).
 */
fun isSystemReducedMotionEnabled(context: Context): Boolean {
    return try {
        val scale = Settings.Global.getFloat(
            context.contentResolver,
            Settings.Global.ANIMATOR_DURATION_SCALE,
            1.0f,
        )
        scale == 0f
    } catch (_: Throwable) {
        false
    }
}

@Composable
fun rememberSystemReducedMotion(): Boolean {
    val context = LocalContext.current
    return remember(context) { isSystemReducedMotionEnabled(context) }
}
