package app.acloudroid.suite.design.components

import org.junit.Assert.assertEquals
import org.junit.Test

class SuiteLayoutPolicyTest {

    @Test
    fun windowSizeClassifiesMaterial3Breakpoints() {
        assertEquals(SuiteWindowSize.Compact, SuiteLayoutPolicy.resolveWindowSize(0))
        assertEquals(SuiteWindowSize.Compact, SuiteLayoutPolicy.resolveWindowSize(360))
        assertEquals(SuiteWindowSize.Compact, SuiteLayoutPolicy.resolveWindowSize(599))
        assertEquals(SuiteWindowSize.Medium, SuiteLayoutPolicy.resolveWindowSize(600))
        assertEquals(SuiteWindowSize.Medium, SuiteLayoutPolicy.resolveWindowSize(839))
        assertEquals(SuiteWindowSize.Expanded, SuiteLayoutPolicy.resolveWindowSize(840))
        assertEquals(SuiteWindowSize.Expanded, SuiteLayoutPolicy.resolveWindowSize(1280))
    }

    @Test
    fun navigationTypeAdaptsToWidthAndDestinationCount() {
        assertEquals(SuiteNavigationType.None, SuiteLayoutPolicy.resolveNavigationType(360, 0))
        assertEquals(SuiteNavigationType.None, SuiteLayoutPolicy.resolveNavigationType(360, 1))
        assertEquals(SuiteNavigationType.None, SuiteLayoutPolicy.resolveNavigationType(900, 1))
        assertEquals(SuiteNavigationType.BottomBar, SuiteLayoutPolicy.resolveNavigationType(360, 2))
        assertEquals(SuiteNavigationType.BottomBar, SuiteLayoutPolicy.resolveNavigationType(599, 5))
        assertEquals(SuiteNavigationType.NavigationRail, SuiteLayoutPolicy.resolveNavigationType(600, 2))
        assertEquals(SuiteNavigationType.NavigationRail, SuiteLayoutPolicy.resolveNavigationType(840, 4))
    }

    @Test
    fun mediaGridColumnsScaleWithinBounds() {
        assertEquals(3, SuiteLayoutPolicy.resolveMediaGridColumns(widthDp = 0))
        assertEquals(3, SuiteLayoutPolicy.resolveMediaGridColumns(widthDp = 320))
        assertEquals(3, SuiteLayoutPolicy.resolveMediaGridColumns(widthDp = 360))
        assertEquals(5, SuiteLayoutPolicy.resolveMediaGridColumns(widthDp = 600))
        assertEquals(7, SuiteLayoutPolicy.resolveMediaGridColumns(widthDp = 840))
        assertEquals(8, SuiteLayoutPolicy.resolveMediaGridColumns(widthDp = 1280))
    }

    @Test(expected = IllegalArgumentException::class)
    fun mediaGridRejectsNonPositiveCellSize() {
        SuiteLayoutPolicy.resolveMediaGridColumns(widthDp = 360, minCellSizeDp = 0)
    }
}
