package app.acloudroid.suite.calendar;

import java.time.*;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class AgendaTest {
    private final ZoneId ny=ZoneId.of("America/New_York");
    private final LocalDate day=LocalDate.parse("2027-03-14");

    @Test public void springTransitionShowsCorrectOffsets() {
        Agenda.Event e=Agenda.parse("test\tTest\tinstant\t1805005800\t1805009400").get(0);
        assertTrue(e.interval(ny).contains("01:30 -05:00"));
        assertTrue(e.interval(ny).contains("03:30 -04:00"));
    }
    @Test public void civilDaysDoNotShift() {
        List<Agenda.Event> rows=Agenda.parse("test\tTest\tday\t20891\t20893");
        for(ZoneId zone:Arrays.asList(ny,ZoneId.of("Pacific/Kiritimati"))) {
            assertEquals(1,Agenda.onDay(rows,day,zone).size());
            assertEquals(1,Agenda.onDay(rows,day.plusDays(1),zone).size());
            assertTrue(Agenda.onDay(rows,day.plusDays(2),zone).isEmpty());
        }
    }
    @Test public void endsAtMidnightIsNotAnotherDay() {
        long end=day.plusDays(1).atStartOfDay(ny).toEpochSecond();
        List<Agenda.Event> rows=Agenda.parse("x\tX\tinstant\t"+(end-1800)+"\t"+end);
        assertEquals(1,Agenda.onDay(rows,day,ny).size());
        assertTrue(Agenda.onDay(rows,day.plusDays(1),ny).isEmpty());
    }
    @Test public void invalidAndDuplicateRejected() {
        for(String s:Arrays.asList("x\tX\tday\t2\t2", "x\tX\tday\t1\t2\nx\tY\tday\t2\t3"))
            assertThrows(IllegalArgumentException.class,()->Agenda.parse(s));
    }
}
