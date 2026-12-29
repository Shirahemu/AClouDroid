package app.acloudroid.suite.reminders

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

internal object ReminderNative {
    init { System.loadLibrary("reminders_fixture") }
    external fun read(row: Int, field: Int): Long
}

internal sealed interface Due {
    data object None : Due
    data class AllDay(val date: LocalDate) : Due
    data class Timed(val instant: Instant) : Due
}

internal data class Entry(val title: Int, val list: Int, val group: Int, val done: Boolean, val due: Due)

internal fun snapshot(read: (Int, Int) -> Long): List<Entry> {
    val count = read(-1, 0)
    require(count in 0L..64L)
    return List(count.toInt()) { row ->
        fun field(n: Int, range: LongRange): Int {
            val value = read(row, n)
            require(value in range)
            return value.toInt()
        }
        val due = when (field(4, 0L..2L)) {
            0 -> Due.None
            1 -> Due.AllDay(LocalDate.ofEpochDay(read(row, 5)))
            else -> Due.Timed(Instant.ofEpochSecond(read(row, 5)))
        }
        Entry(field(0, 0L..4L), field(1, 0L..2L), field(2, 0L..1L), field(3, 0L..1L) == 1, due)
    }
}

internal enum class Status { ALL, OPEN, COMPLETED }
internal fun List<Entry>.select(group: Int?, list: Int?, status: Status, query: String,
                               title: (Int) -> String): List<Entry> = filter { row ->
    (group == null || row.group == group) && (list == null || row.list == list) &&
        (status == Status.ALL || row.done == (status == Status.COMPLETED)) &&
        title(row.title).contains(query.trim(), ignoreCase = true)
}

internal fun Due.display(zone: ZoneId, locale: Locale): String? = when (this) {
    Due.None -> null
    is Due.AllDay -> DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(locale).format(date)
    is Due.Timed -> {
        val zoned = instant.atZone(zone)
        val local = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
            .withLocale(locale).format(zoned)
        // Numeric offset distinguishes the repeated hour when daylight saving time ends.
        "$local (${zoned.offset.id})"
    }
}
