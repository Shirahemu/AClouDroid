package app.acloudroid.suite.design.components

import java.text.NumberFormat
import java.util.Locale

/**
 * Pure, locale-aware badge count formatting helper.
 *
 * Separates the compact visual badge representation (capped at [maxDisplayCount] with an
 * overflow flag so callers format it via a localized resource pattern such as `%1$s+`)
 * from the exact formatted count used in TalkBack / accessibility semantics.
 */
data class SuiteFormattedBadge(
    val displayCountText: String,
    val isOverflow: Boolean,
    val exactCountText: String,
    val rawCount: Int,
)

object SuiteBadgeFormatter {
    const val DEFAULT_MAX_DISPLAY_COUNT: Int = 99

    fun format(
        count: Int,
        locale: Locale = Locale.getDefault(),
        maxDisplayCount: Int = DEFAULT_MAX_DISPLAY_COUNT,
    ): SuiteFormattedBadge? {
        require(maxDisplayCount >= 1) { "maxDisplayCount must be at least 1" }
        if (count <= 0) return null
        val formatter = NumberFormat.getIntegerInstance(locale)
        val exactText = formatter.format(count)
        return if (count > maxDisplayCount) {
            SuiteFormattedBadge(
                displayCountText = formatter.format(maxDisplayCount),
                isOverflow = true,
                exactCountText = exactText,
                rawCount = count,
            )
        } else {
            SuiteFormattedBadge(
                displayCountText = exactText,
                isOverflow = false,
                exactCountText = exactText,
                rawCount = count,
            )
        }
    }
}
