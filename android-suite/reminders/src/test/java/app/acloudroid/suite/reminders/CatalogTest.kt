package app.acloudroid.suite.reminders

import java.time.*
import java.util.Locale
import org.junit.Assert.*
import org.junit.Test

class CatalogTest {
    @Test fun intersectionAndCaseInsensitiveSearch() {
        val rows = listOf(Entry(0, 0, 0, false, Due.None), Entry(1, 1, 0, true, Due.None))
        assertEquals(listOf(rows[1]), rows.select(0, 1, Status.COMPLETED, " bOX ") { listOf("Plant", "Boxes")[it] })
        assertTrue(rows.select(1, null, Status.ALL, "") { "" }.isEmpty())
        assertTrue(rows.select(null, 1, Status.OPEN, "") { "" }.isEmpty())
    }

    @Test fun allDayUnaffectedByZoneAndNoDateIsNotEpoch() {
        val due = Due.AllDay(LocalDate.parse("2026-03-08"))
        assertEquals(due.display(ZoneOffset.UTC, Locale.US), due.display(ZoneId.of("Pacific/Honolulu"), Locale.US))
        assertNull(Due.None.display(ZoneOffset.UTC, Locale.US))
    }

    @Test fun repeatedLocalHourKeepsDistinctOffsets() {
        val z = ZoneId.of("America/New_York")
        val early = Due.Timed(Instant.parse("2026-11-01T05:30:00Z")).display(z, Locale.US)
        val late = Due.Timed(Instant.parse("2026-11-01T06:30:00Z")).display(z, Locale.US)
        assertTrue(early.orEmpty().endsWith("(-04:00)"))
        assertTrue(late.orEmpty().endsWith("(-05:00)"))
    }

    @Test fun corruptBridgeCountRejected() {
        assertThrows(IllegalArgumentException::class.java) { snapshot { _, _ -> Long.MAX_VALUE } }
    }
}
