package app.acloudroid.suite.reminders

import java.time.ZoneId
import java.util.Locale

/** Runs against the actual Linux JNI library, not a Kotlin fake. No Android or account required. */
fun main() {
    val rows = snapshot(ReminderNative::read)
    check(rows.size == 5 && rows.count { it.done } == 1)
    check(rows.map { it.group }.toSet() == setOf(0, 1))
    check(rows.map { it.list }.toSet() == setOf(0, 1, 2))
    val early = rows[2].due.display(ZoneId.of("America/New_York"), Locale.US)
    val late = rows[3].due.display(ZoneId.of("America/New_York"), Locale.US)
    check(early != late && early.orEmpty().contains("-04:00") && late.orEmpty().contains("-05:00"))
    check(ReminderNative.read(Int.MAX_VALUE, 4) == Long.MIN_VALUE)
    println("Actual JVM → Rust JNI fixture: 5 reminders, date/zone/offsets and rejected index verified")
}
