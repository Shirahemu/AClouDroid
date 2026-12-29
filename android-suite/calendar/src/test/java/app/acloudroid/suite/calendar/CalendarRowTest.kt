package app.acloudroid.suite.calendar

import java.time.LocalDate
import java.time.ZoneId
import org.junit.Assert.*
import org.junit.Test

class CalendarRowTest {
    private val day = LocalDate.parse("2027-03-14")
    @Test fun decodedUtcInstantsAcrossSpringGap() {
        val row = CalendarRow("event","calendar","Studio","Sample",false,1805005800L,1805009400L,false)
        val zone = ZoneId.of("America/New_York")
        assertTrue(row.overlaps(day, zone))
        assertTrue(row.interval(zone).contains("01:30 -05:00"))
        assertTrue(row.interval(zone).contains("03:30 -04:00"))
    }

    @Test fun allDayIsCivilEvenWithNonHourViewerZone() {
        val row = CalendarRow("event","calendar","Studio","Sample",true,20891,20893,false)
        for (zone in listOf(ZoneId.of("Asia/Kathmandu"),ZoneId.of("America/New_York"))) {
            assertTrue(row.overlaps(day, zone))
            assertTrue(row.overlaps(day.plusDays(1), zone))
            assertFalse(row.overlaps(day.plusDays(2), zone))
            assertEquals("All day · 2027-03-14 to 2027-03-15", row.interval(zone))
        }
    }
}
