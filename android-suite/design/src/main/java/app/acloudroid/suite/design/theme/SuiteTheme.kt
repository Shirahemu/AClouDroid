package app.acloudroid.suite.design.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalContext

/**
 * Root Material 3 theme for all AClouDroid suite applications.
 *
 * - Follows system light/dark mode by default ([SuiteThemeMode.System]), with optional explicit overrides.
 * - Uses Android 12+ (API 31+) dynamic system colors when [dynamicColor] is `true` and
 *   [contrastMode] is [SuiteContrastMode.Standard].
 * - Falls back to accessible mineral-cobalt / slate-teal palettes on API 29-30, when
 *   [dynamicColor] is `false`, or when [SuiteContrastMode.High] is selected.
 * - Optionally synchronizes host activity edge-to-edge system bar polarity via [applyEdgeToEdge].
 */
@Composable
fun SuiteTheme(
    themeMode: SuiteThemeMode = SuiteThemeMode.System,
    dynamicColor: Boolean = true,
    contrastMode: SuiteContrastMode = SuiteContrastMode.Standard,
    reducedMotion: Boolean? = null,
    applyEdgeToEdge: Boolean = false,
    content: @Composable () -> Unit,
) {
    val systemDarkTheme = isSystemInDarkTheme()
    val isDarkTheme = SuiteThemePolicy.resolveDarkTheme(
        themeMode = themeMode,
        systemDarkTheme = systemDarkTheme,
    )
    val colorSchemeSource = SuiteThemePolicy.resolveColorSchemeSource(
        sdkInt = Build.VERSION.SDK_INT,
        dynamicColorRequested = dynamicColor,
        isDarkTheme = isDarkTheme,
        contrastMode = contrastMode,
    )
    val context = LocalContext.current
    val colorScheme: ColorScheme = when (colorSchemeSource) {
        SuiteColorSchemeSource.DynamicLight -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                dynamicLightColorScheme(context)
            } else {
                SuiteLightColorScheme
            }
        }
        SuiteColorSchemeSource.DynamicDark -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                dynamicDarkColorScheme(context)
            } else {
                SuiteDarkColorScheme
            }
        }
        SuiteColorSchemeSource.StaticLight -> SuiteLightColorScheme
        SuiteColorSchemeSource.StaticDark -> SuiteDarkColorScheme
        SuiteColorSchemeSource.StaticHighContrastLight -> SuiteHighContrastLightColorScheme
        SuiteColorSchemeSource.StaticHighContrastDark -> SuiteHighContrastDarkColorScheme
    }

    val resolvedReducedMotion = reducedMotion ?: rememberSystemReducedMotion()

    if (applyEdgeToEdge) {
        SuiteEdgeToEdgeEffect(darkTheme = isDarkTheme)
    }

    val config = SuiteThemeConfig(
        isDarkTheme = isDarkTheme,
        colorSchemeSource = colorSchemeSource,
        contrastMode = contrastMode,
        reducedMotion = resolvedReducedMotion,
    )

    CompositionLocalProvider(
        LocalSuiteReducedMotion provides resolvedReducedMotion,
        LocalSuiteThemeConfig provides config,
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = SuiteTypography,
            shapes = SuiteShapes,
            content = content,
        )
    }
}
