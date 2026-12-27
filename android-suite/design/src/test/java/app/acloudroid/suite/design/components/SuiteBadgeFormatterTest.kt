package app.acloudroid.suite.design.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.text.NumberFormat
import java.util.Locale

class SuiteBadgeFormatterTest {

    @Test
    fun nonPositiveCountsReturnNull() {
        assertNull(SuiteBadgeFormatter.format(0, Locale.US))
        assertNull(SuiteBadgeFormatter.format(-5, Locale.US))
    }

    @Test
    fun countsWithinLimitPreserveExactDisplayAndSemantics() {
        val single = SuiteBadgeFormatter.format(1, Locale.US)
        assertNotNull(single)
        assertEquals("1", single!!.displayCountText)
        assertFalse(single.isOverflow)
        assertEquals("1", single.exactCountText)
        assertEquals(1, single.rawCount)

        val boundary = SuiteBadgeFormatter.format(99, Locale.US)
        assertNotNull(boundary)
        assertEquals("99", boundary!!.displayCountText)
        assertFalse(boundary.isOverflow)
        assertEquals("99", boundary.exactCountText)
        assertEquals(99, boundary.rawCount)
    }

    @Test
    fun overflowCountsCapVisualDisplayButRetainExactCountForSemantics() {
        val overflow = SuiteBadgeFormatter.format(142, Locale.US)
        assertNotNull(overflow)
        assertEquals("99", overflow!!.displayCountText)
        assertTrue(overflow.isOverflow)
        assertEquals("142", overflow.exactCountText)
        assertEquals(142, overflow.rawCount)
    }

    @Test
    fun formattingRespectsLocaleNumberFormat() {
        val arabicLocale = Locale.forLanguageTag("ar-EG")
        val expectedCap = NumberFormat.getIntegerInstance(arabicLocale).format(99)
        val expectedExact = NumberFormat.getIntegerInstance(arabicLocale).format(1234)
        val formatted = SuiteBadgeFormatter.format(1234, arabicLocale)
        assertNotNull(formatted)
        assertEquals(expectedCap, formatted!!.displayCountText)
        assertTrue(formatted.isOverflow)
        assertEquals(expectedExact, formatted.exactCountText)

        val russianLocale = Locale.forLanguageTag("ru-RU")
        val expectedRuExact = NumberFormat.getIntegerInstance(russianLocale).format(1234)
        val formattedRu = SuiteBadgeFormatter.format(1234, russianLocale)
        assertNotNull(formattedRu)
        assertEquals(expectedRuExact, formattedRu!!.exactCountText)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsNonPositiveMaxDisplayCount() {
        SuiteBadgeFormatter.format(10, Locale.US, maxDisplayCount = 0)
    }
}
