package app.acloudroid.suite.design.theme

import android.os.Build

/**
 * Caller-configurable theme brightness preference.
 */
enum class SuiteThemeMode {
    /** Follow the Android system dark-mode setting (default). */
    System,
    /** Force the light palette regardless of system setting. */
    Light,
    /** Force the dark palette regardless of system setting. */
    Dark,
}

/**
 * Contrast preference for static fallback palettes.
 */
enum class SuiteContrastMode {
    /** Standard Material 3 WCAG AA contrast tokens. */
    Standard,
    /** Elevated WCAG AAA contrast static palette; overrides dynamic wallpaper colors. */
    High,
}

/**
 * Resolved color scheme origin selected by [SuiteThemePolicy].
 */
enum class SuiteColorSchemeSource {
    DynamicLight,
    DynamicDark,
    StaticLight,
    StaticDark,
    StaticHighContrastLight,
    StaticHighContrastDark,
}

/**
 * Pure, deterministic theme policy functions that can be unit-tested on the JVM without
 * Android framework mocks.
 */
object SuiteThemePolicy {
    /** Android 12 (API 31) is the minimum release supporting Material You dynamic colors. */
    const val DYNAMIC_COLOR_MIN_SDK: Int = Build.VERSION_CODES.S

    fun isDynamicColorSupported(sdkInt: Int = Build.VERSION.SDK_INT): Boolean {
        return sdkInt >= DYNAMIC_COLOR_MIN_SDK
    }

    fun resolveDarkTheme(
        themeMode: SuiteThemeMode,
        systemDarkTheme: Boolean,
    ): Boolean = when (themeMode) {
        SuiteThemeMode.System -> systemDarkTheme
        SuiteThemeMode.Light -> false
        SuiteThemeMode.Dark -> true
    }

    fun resolveColorSchemeSource(
        sdkInt: Int,
        dynamicColorRequested: Boolean,
        isDarkTheme: Boolean,
        contrastMode: SuiteContrastMode = SuiteContrastMode.Standard,
    ): SuiteColorSchemeSource {
        if (contrastMode == SuiteContrastMode.High) {
            return if (isDarkTheme) {
                SuiteColorSchemeSource.StaticHighContrastDark
            } else {
                SuiteColorSchemeSource.StaticHighContrastLight
            }
        }
        val useDynamic = dynamicColorRequested && isDynamicColorSupported(sdkInt)
        return when {
            useDynamic && isDarkTheme -> SuiteColorSchemeSource.DynamicDark
            useDynamic && !isDarkTheme -> SuiteColorSchemeSource.DynamicLight
            isDarkTheme -> SuiteColorSchemeSource.StaticDark
            else -> SuiteColorSchemeSource.StaticLight
        }
    }
}
