package app.acloudroid.suite.calendar;

import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.nio.charset.StandardCharsets;
import java.util.stream.Collectors;

/** Read-only projection of our local TSV contract, not a network protocol. */
public final class Agenda {
    private Agenda() {}
    public static final class Event {
        public final String id, title;
        public final boolean allDay;
        private final long start, end;
        private Event(String id, String title, boolean allDay, long start, long end) {
            this.id=id; this.title=title; this.allDay=allDay; this.start=start; this.end=end;
        }
        boolean overlaps(LocalDate day, ZoneId zone) {
            if (allDay) return start <= day.toEpochDay() && day.toEpochDay() < end;
            long left=day.atStartOfDay(zone).toEpochSecond(), right=day.plusDays(1).atStartOfDay(zone).toEpochSecond();
            return left < right && start < right && end > left;
        }
        public String interval(ZoneId zone) {
            if (allDay) {
                LocalDate first=LocalDate.ofEpochDay(start), last=LocalDate.ofEpochDay(end-1);
                return "All day · " + first + (last.equals(first) ? "" : " to " + last);
            }
            DateTimeFormatter fmt=DateTimeFormatter.ofPattern("MMM d, HH:mm XXX", Locale.ENGLISH).withZone(zone);
            return fmt.format(Instant.ofEpochSecond(start)) + " to " + fmt.format(Instant.ofEpochSecond(end));
        }
    }
    public static List<Event> parse(String text) {
        if (text.getBytes(StandardCharsets.UTF_8).length>65536) throw new IllegalArgumentException("Invalid agenda");
        Set<String> ids=new HashSet<>(); List<Event> rows=new ArrayList<>();
        // Accept one trailing newline and CRLF; reject empty interior rows.
        if (text.isEmpty()) return Collections.emptyList();
        if (text.endsWith("\n")) text=text.substring(0,text.length()-1);
        for (String row:text.split("\n",-1)) {
            if (row.endsWith("\r")) row=row.substring(0,row.length()-1);
            String[] c=row.split("\t",-1);
            if (c.length!=5 || !c[0].matches("[a-z-]{1,64}") || !ids.add(c[0]) ||
                c[1].trim().isEmpty() || c[1].getBytes(StandardCharsets.UTF_8).length>128 ||
                c[1].chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException("Invalid agenda");
            boolean allDay="day".equals(c[2]);
            long start=Long.parseLong(c[3]),end=Long.parseLong(c[4]);
            if ((!allDay && !"instant".equals(c[2])) || start>=end ||
                start<(allDay?-25567L:-2208988800L) || end>(allDay?47847L:4133980800L))
                throw new IllegalArgumentException("Invalid interval");
            rows.add(new Event(c[0],c[1],allDay,start,end));
        }
        return Collections.unmodifiableList(rows);
    }
    public static List<Event> onDay(List<Event> events, LocalDate day, ZoneId zone) {
        return events.stream().filter(e -> e.overlaps(day,zone))
            .sorted(Comparator.comparing((Event e) -> !e.allDay).thenComparingLong(e->e.start).thenComparing(e->e.id))
            .collect(Collectors.toList());
    }
}
