package app.acloudroid.suite.calendar

import android.content.Context
import app.acloudroid.suite.jnibridge.*
import app.acloudroid.suite.securestorage.integration.*
import app.acloudroid.suite.securestorage.SessionRegion
import java.time.LocalDate
import java.time.ZoneId
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import org.json.JSONObject

internal object PlatformCalendarGateway {
    const val available = true
    fun create(context: Context): CalendarGateway = NativeCalendarGateway(context.applicationContext)
}

private class NativeCalendarGateway(private val context: Context) : CalendarGateway {
    private val closing = AtomicBoolean(false)
    private val token = AtomicReference<BridgeCancellationToken?>()
    @Volatile private var store: ScopedSecureStorage? = null
    @Volatile private var bridge: JniBridgeClient? = null
    @Volatile private var generation: Long = 0
    private val lock = Any()
    private val openingFinished = CountDownLatch(1)
    private var openingStarted = false

    private fun <T> integration(result: IntegrationResult<T>): T = when (result) {
        is IntegrationResult.Success -> result.value
        is IntegrationResult.Failure -> error("Calendar session unavailable")
    }
    private fun <T> result(result: BridgeResult<T>): T = when (result) {
        is BridgeResult.Success -> result.value
        is BridgeResult.CommittedAfterCancel -> error("Session changed; cleanup required")
        is BridgeResult.Failure -> error("Calendar operation unavailable")
    }

    override fun open() {
        synchronized(lock) {
            check(!closing.get() && !openingStarted)
            openingStarted = true
        }
        try {
        val scoped = integration(ScopedSecureStorage.create(context, SecureService.CALENDAR, SessionRegion.GLOBAL))
        store = scoped
        val epoch = integration(scoped.coordinator.runColdStartCleanup())
        check(!closing.get())
        val attempt = integration(scoped.coordinator.authorizeSignInAttempt(expectedEpoch = epoch))
        val client = result(JniBridgeClient.createScoped(
            ScopedBridgeConfig(service = ScopedService.CALENDAR, applicationId = context.packageName, region = BridgeRegion.GLOBAL),
            KeystoreBridgeStore(scoped.nativeCallback),
        ))
        bridge = client
        check(!closing.get())
        generation = result(client.openFixtureSessionBlocking(attempt.value)).summary.generation
        check(generation > 0 && !closing.get())
        } finally { openingFinished.countDown() }
    }

    override fun read(day: LocalDate, zone: ZoneId): List<CalendarRow> {
        check(!closing.get())
        val client = checkNotNull(bridge)
        val current = generation
        check(current > 0)
        fun call(operation: ScopedReadOperation): ByteArray {
            val cancelToken = BridgeCancellationToken()
            check(token.compareAndSet(null, cancelToken))
            return try {
                if (closing.get()) cancelToken.cancel()
                result(client.readScopedBlocking(current, operation, cancelToken))
            } finally {
                token.compareAndSet(cancelToken, null)
            }
        }
        // Shared Rust decoder binds events to collections, Android repeats the
        // parent check on the bounded projection. Never accepts raw wire bodies.
        val collections = call(ScopedReadOperation.CalendarCollections).useProjection("collections") { json ->
            val map = mutableMapOf<String, String>()
            for (i in 0 until json.length()) {
                val item = json.getJSONObject(i)
                check(item.length() == 2)
                check(map.put(item.getString("id"), item.getString("title")) == null)
            }
            map
        }
        val rows = call(ScopedReadOperation.CalendarList(day.toString(), zone.id)).useProjection("events") { json ->
            val seen = mutableSetOf<Pair<String, String>>()
            List(json.length()) { i ->
                val item = json.getJSONObject(i)
                val id = item.getString("id")
                val calendarId = item.getString("calendarId")
                val title = item.getString("title")
                val allDay = item.getBoolean("allDay")
                val start = item.getLong("start")
                val end = item.getLong("end")
                check(item.length() == 8 && start < end && seen.add(calendarId to id))
                check(if (allDay) start >= -25567L && end <= 47847L else start >= -2209040000L && end <= 4134040000L)
                CalendarRow(id, calendarId, checkNotNull(collections[calendarId]), title,
                    allDay, start, end, item.getBoolean("recurrenceUnsupported"))
            }
        }
        check(!closing.get() && generation == current)
        return rows
    }
    private inline fun <T> ByteArray.useProjection(key: String, decode: (org.json.JSONArray) -> T): T = try {
        check(size <= 1_048_576)
        val root = JSONObject(toString(Charsets.UTF_8))
        check(root.length() == 1)
        val array = root.getJSONArray(key)
        check(array.length() <= 256)
        decode(array)
    } finally { fill(0) }

    override fun cancel() {
        token.get()?.cancel()
    }

    override fun close() {
        val started = synchronized(lock) {
            closing.set(true)
            openingStarted
        }
        cancel()
        // Never hold a Kotlin lock over blocking native calls or Keystore.
        // Invalidate native auth immediately if the bridge already exists.
        val first = bridge
        first?.let { result(it.closeBridge()) }
        if (started) check(openingFinished.await(10, TimeUnit.SECONDS)) { "Calendar cleanup pending" }
        val later = bridge
        if (later !== first) later?.let { result(it.closeBridge()) }
        generation = 0
        store?.let { integration(it.coordinator.logout()); it.close() }
        bridge = null
        store = null
    }
}
