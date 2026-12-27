package app.acloudroid.suite.design.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

class SuiteThemePolicyTest {

    @Test
    fun dynamicColorSupportedOnlyOnAndroid12AndHigher() {
        assertFalse(SuiteThemePolicy.isDynamicColorSupported(29))
        assertFalse(SuiteThemePolicy.isDynamicColorSupported(30))
        assertTrue(SuiteThemePolicy.isDynamicColorSupported(31))
        assertTrue(SuiteThemePolicy.isDynamicColorSupported(37))
    }

    @Test
    fun themeModeResolvesSystemAndExplicitOverrides() {
        assertFalse(SuiteThemePolicy.resolveDarkTheme(SuiteThemeMode.System, systemDarkTheme = false))
        assertTrue(SuiteThemePolicy.resolveDarkTheme(SuiteThemeMode.System, systemDarkTheme = true))
        assertFalse(SuiteThemePolicy.resolveDarkTheme(SuiteThemeMode.Light, systemDarkTheme = true))
        assertTrue(SuiteThemePolicy.resolveDarkTheme(SuiteThemeMode.Dark, systemDarkTheme = false))
    }

    @Test
    fun colorSchemeSourceUsesDynamicOnlyWhenSupportedAndRequested() {
        assertEquals(
            SuiteColorSchemeSource.StaticLight,
            SuiteThemePolicy.resolveColorSchemeSource(
                sdkInt = 30,
                dynamicColorRequested = true,
                isDarkTheme = false,
            ),
        )
        assertEquals(
            SuiteColorSchemeSource.StaticDark,
            SuiteThemePolicy.resolveColorSchemeSource(
                sdkInt = 30,
                dynamicColorRequested = true,
                isDarkTheme = true,
            ),
        )
        assertEquals(
            SuiteColorSchemeSource.DynamicLight,
            SuiteThemePolicy.resolveColorSchemeSource(
                sdkInt = 31,
                dynamicColorRequested = true,
                isDarkTheme = false,
            ),
        )
        assertEquals(
            SuiteColorSchemeSource.DynamicDark,
            SuiteThemePolicy.resolveColorSchemeSource(
                sdkInt = 37,
                dynamicColorRequested = true,
                isDarkTheme = true,
            ),
        )
        assertEquals(
            SuiteColorSchemeSource.StaticDark,
            SuiteThemePolicy.resolveColorSchemeSource(
                sdkInt = 37,
                dynamicColorRequested = false,
                isDarkTheme = true,
            ),
        )
    }

    @Test
    fun highContrastModeOverridesDynamicColorsWithStaticHighContrastPalettes() {
        assertEquals(
            SuiteColorSchemeSource.StaticHighContrastLight,
            SuiteThemePolicy.resolveColorSchemeSource(
                sdkInt = 37,
                dynamicColorRequested = true,
                isDarkTheme = false,
                contrastMode = SuiteContrastMode.High,
            ),
        )
        assertEquals(
            SuiteColorSchemeSource.StaticHighContrastDark,
            SuiteThemePolicy.resolveColorSchemeSource(
                sdkInt = 37,
                dynamicColorRequested = true,
                isDarkTheme = true,
                contrastMode = SuiteContrastMode.High,
            ),
        )
    }

    @Test
    fun standardPalettesMeetWcagAaContrastRatios() {
        assertSchemeContrast(SuiteLightColorScheme, minRatio = 4.5, label = "SuiteLightColorScheme")
        assertSchemeContrast(SuiteDarkColorScheme, minRatio = 4.5, label = "SuiteDarkColorScheme")
    }

    @Test
    fun highContrastPalettesMeetWcagAaaContrastRatios() {
        assertSchemeContrast(
            SuiteHighContrastLightColorScheme,
            minRatio = 7.0,
            label = "SuiteHighContrastLightColorScheme",
        )
        assertSchemeContrast(
            SuiteHighContrastDarkColorScheme,
            minRatio = 7.0,
            label = "SuiteHighContrastDarkColorScheme",
        )
    }

    private fun assertSchemeContrast(scheme: ColorScheme, minRatio: Double, label: String) {
        val pairs = listOf(
            "onPrimary/primary" to (scheme.onPrimary to scheme.primary),
            "onPrimaryContainer/primaryContainer" to (scheme.onPrimaryContainer to scheme.primaryContainer),
            "onSecondary/secondary" to (scheme.onSecondary to scheme.secondary),
            "onSecondaryContainer/secondaryContainer" to (scheme.onSecondaryContainer to scheme.secondaryContainer),
            "onTertiary/tertiary" to (scheme.onTertiary to scheme.tertiary),
            "onTertiaryContainer/tertiaryContainer" to (scheme.onTertiaryContainer to scheme.tertiaryContainer),
            "onError/error" to (scheme.onError to scheme.error),
            "onErrorContainer/errorContainer" to (scheme.onErrorContainer to scheme.errorContainer),
            "onBackground/background" to (scheme.onBackground to scheme.background),
            "onSurface/surface" to (scheme.onSurface to scheme.surface),
            "onSurfaceVariant/surfaceVariant" to (scheme.onSurfaceVariant to scheme.surfaceVariant),
        )
        pairs.forEach { (pairName, colors) ->
            val ratio = contrastRatio(colors.first, colors.second)
            assertTrue(
                "$label $pairName contrast ratio $ratio is below $minRatio",
                ratio >= minRatio,
            )
        }
    }

    private fun contrastRatio(foreground: Color, background: Color): Double {
        val l1 = relativeLuminance(foreground)
        val l2 = relativeLuminance(background)
        val lighter = max(l1, l2)
        val darker = min(l1, l2)
        return (lighter + 0.05) / (darker + 0.05)
    }

    private fun relativeLuminance(color: Color): Double {
        fun linearize(channel: Float): Double {
            val c = channel.toDouble()
            return if (c <= 0.03928) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * linearize(color.red) +
            0.7152 * linearize(color.green) +
            0.0722 * linearize(color.blue)
    }
}
