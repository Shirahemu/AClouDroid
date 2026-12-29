package app.acloudroid.suite.reminders

import java.time.*
import java.util.Locale
import org.junit.Assert.*
import org.junit.Test

class CatalogTest {
    @Test fun intersectionAndCaseInsensitiveSearch() {
        val rows=listOf(
            Entry("1","Plant","desk",false,Due.None,null,false),
            Entry("2","Boxes","supplies",true,Due.None,null,false))
        val lists=listOf(ReminderList("group","Studio",true,null),
            ReminderList("subgroup","Storage",true,"group"),
            ReminderList("desk","Desk",false,"group"),
            ReminderList("supplies","Supplies",false,"subgroup"))
        val catalog=Catalog(lists,rows)
        assertEquals(listOf(rows[1]),catalog.select("group","supplies",Status.COMPLETED," bOX "))
        assertTrue(catalog.select("missing",null,Status.ALL,"").isEmpty())
        assertTrue(catalog.select(null,"supplies",Status.OPEN,"").isEmpty())
    }
    @Test fun allDayUnaffectedByZoneAndNoDateIsNotEpoch() {
        val due=Due.AllDay(LocalDate.parse("2026-03-08"))
        assertEquals(due.display(ZoneOffset.UTC,Locale.US),due.display(ZoneId.of("Pacific/Honolulu"),Locale.US))
        assertNull(Due.None.display(ZoneOffset.UTC,Locale.US))
    }
    @Test fun repeatedLocalHourKeepsDistinctOffsets() {
        val z=ZoneId.of("America/New_York")
        val early=Due.Timed(Instant.parse("2026-11-01T05:30:00Z"),null).display(z,Locale.US)
        val late=Due.Timed(Instant.parse("2026-11-01T06:30:00Z"),null).display(z,Locale.US)
        assertTrue(early.orEmpty().endsWith("(-04:00)"))
        assertTrue(late.orEmpty().endsWith("(-05:00)"))
    }
    @Test fun cyclicListProjectionTerminates() {
        val c=Catalog(listOf(ReminderList("a","A",true,"b"),ReminderList("b","B",true,"a")),
            listOf(Entry("1","Sample","a",false,Due.None,null,false)))
        assertTrue(c.select("missing",null,Status.ALL,"").isEmpty())
    }
}
