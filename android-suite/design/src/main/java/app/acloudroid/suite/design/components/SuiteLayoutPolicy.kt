package app.acloudroid.suite.design.components

/**
 * Canonical Material 3 width classes used to adapt navigation and grid layouts.
 */
enum class SuiteWindowSize {
    /** Width < 600dp (phones in portrait). */
    Compact,
    /** Width 600dp..839dp (foldables, small tablets, landscape phones). */
    Medium,
    /** Width >= 840dp (tablets, desktop windows). */
    Expanded,
}

/**
 * Navigation chrome selected for a given window width and destination count.
 */
enum class SuiteNavigationType {
    None,
    BottomBar,
    NavigationRail,
}

/**
 * Pure layout calculations shared across shell and media grid components.
 */
object SuiteLayoutPolicy {
    const val MEDIUM_MIN_WIDTH_DP: Int = 600
    const val EXPANDED_MIN_WIDTH_DP: Int = 840
    const val DEFAULT_MEDIA_MIN_CELL_DP: Int = 112
    const val DEFAULT_MEDIA_MIN_COLUMNS: Int = 3
    const val DEFAULT_MEDIA_MAX_COLUMNS: Int = 8

    fun resolveWindowSize(widthDp: Int): SuiteWindowSize = when {
        widthDp >= EXPANDED_MIN_WIDTH_DP -> SuiteWindowSize.Expanded
        widthDp >= MEDIUM_MIN_WIDTH_DP -> SuiteWindowSize.Medium
        else -> SuiteWindowSize.Compact
    }

    fun resolveNavigationType(
        widthDp: Int,
        destinationCount: Int,
    ): SuiteNavigationType {
        if (destinationCount < 2) return SuiteNavigationType.None
        return when (resolveWindowSize(widthDp)) {
            SuiteWindowSize.Compact -> SuiteNavigationType.BottomBar
            SuiteWindowSize.Medium, SuiteWindowSize.Expanded -> SuiteNavigationType.NavigationRail
        }
    }

    fun resolveMediaGridColumns(
        widthDp: Int,
        minCellSizeDp: Int = DEFAULT_MEDIA_MIN_CELL_DP,
        minColumns: Int = DEFAULT_MEDIA_MIN_COLUMNS,
        maxColumns: Int = DEFAULT_MEDIA_MAX_COLUMNS,
    ): Int {
        require(minCellSizeDp > 0) { "minCellSizeDp must be positive" }
        require(minColumns >= 1) { "minColumns must be at least 1" }
        require(maxColumns >= minColumns) { "maxColumns must be >= minColumns" }
        if (widthDp <= 0) return minColumns
        val computed = widthDp / minCellSizeDp
        return computed.coerceIn(minColumns, maxColumns)
    }
}
