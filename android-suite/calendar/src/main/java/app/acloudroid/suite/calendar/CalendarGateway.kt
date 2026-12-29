package app.acloudroid.suite.calendar

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

internal data class CalendarRow(
    val id: String, val calendarId: String, val calendarTitle: String, val title: String,
    val allDay: Boolean, val start: Long, val end: Long, val recurrenceUnsupported: Boolean,
) {
    val stableKey: Pair<String, String> get() = calendarId to id
    fun overlaps(day: LocalDate, zone: ZoneId): Boolean {
        if (allDay) return day.toEpochDay() in start until end
        val left = day.atStartOfDay(zone).toEpochSecond()
        val right = day.plusDays(1).atStartOfDay(zone).toEpochSecond()
        return left < right && start < right && end > left
    }
    fun interval(zone: ZoneId): String {
        if (allDay) {
            val first = LocalDate.ofEpochDay(start)
            val last = LocalDate.ofEpochDay(end - 1)
            return if (first == last) "All day · $first" else "All day · $first to $last"
        }
        val fmt = DateTimeFormatter.ofPattern("MMM d, HH:mm XXX", Locale.ENGLISH).withZone(zone)
        return "${fmt.format(Instant.ofEpochSecond(start))} to ${fmt.format(Instant.ofEpochSecond(end))}"
    }
}

internal interface CalendarGateway : AutoCloseable {
    fun open()
    fun read(day: LocalDate, zone: ZoneId): List<CalendarRow>
    fun cancel()
    override fun close()
}
