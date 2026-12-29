package app.acloudroid.suite.calendar

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import android.view.WindowManager
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.theme.SuiteTheme
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

class MainActivity : ComponentActivity() {
    private var gateway: CalendarGateway? = null
    private var epoch = 0L
    private var request: Job? = null
    private var rows by mutableStateOf<List<CalendarRow>?>(null)
    private var message by mutableStateOf("No account is connected.")
    private var active by mutableStateOf(false)
    private var closing by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContent {
            SuiteTheme(applyEdgeToEdge = true) {
                CalendarScreen(rows, active, closing, message, ::open, ::read, ::disconnect)
            }
        }
    }
    private fun open(day: LocalDate, zone: ZoneId) {
        if (closing || active || gateway != null) return
        val client = PlatformCalendarGateway.create(applicationContext) ?: return
        gateway = client
        active = true
        val current = ++epoch
        message = "Opening sample calendar…"
        request = lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) { client.open(); client.read(day, zone) }
                if (epoch == current) { rows = result; message = "" }
            } catch (_: CancellationException) { } catch (_: Exception) {
                if (epoch == current) { disconnect() }
            }
        }
    }
    private fun read(day: LocalDate, zone: ZoneId) {
        val client = gateway ?: return
        if (!active || closing) return
        client.cancel()
        request?.cancel()
        rows = null
        message = "Loading calendar…"
        val current = ++epoch
        request = lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) { client.read(day, zone) }
                if (epoch == current) { rows = result; message = "" }
            } catch (_: CancellationException) { } catch (_: Exception) {
                if (epoch == current) { message = "Calendar unavailable for this date." }
            }
        }
    }
    private fun disconnect() {
        ++epoch
        active = false
        rows = null
        val client = gateway ?: return
        message = "Signing out and clearing session…"
        client.cancel()
        request?.cancel()
        gateway = null
        closing = true
        lifecycleScope.launch(start = CoroutineStart.UNDISPATCHED) {
            val ok = withContext(NonCancellable + Dispatchers.IO) {
                runCatching { client.close() }.isSuccess
            }
            closing = !ok
            message = if (ok) "No account is connected." else "Cleanup incomplete. Reopen the app to retry safely."
        }
    }
    override fun onStop() {
        disconnect()
        super.onStop()
    }
}

@Composable
private fun CalendarScreen(
    events: List<CalendarRow>?, active: Boolean, closing: Boolean, message: String,
    onOpen: (LocalDate, ZoneId) -> Unit, onRead: (LocalDate, ZoneId) -> Unit,
    onLogout: () -> Unit,
) {
    var epoch by remember { mutableLongStateOf(20891L) }
    var zoneName by remember { mutableStateOf("America/New_York") }
    var chooseDate by remember { mutableStateOf(false) }
    var chosen by remember { mutableStateOf<Pair<String, String>?>(null) }
    val day = LocalDate.ofEpochDay(epoch)
    val zone = ZoneId.of(zoneName)
    val event = events?.find { it.stableKey == chosen }
    LaunchedEffect(active) { if (!active) { chosen = null; chooseDate = false; epoch = 20891L; zoneName = "America/New_York" } }
    val changeDay: (Long) -> Unit = { next -> epoch = next; chosen = null; onRead(LocalDate.ofEpochDay(next), zone) }
    val dayLabel = day.format(DateTimeFormatter.ofPattern("EEEE, MMMM d, uuuu", Locale.ENGLISH))
    BackHandler(event != null) { chosen = null }
    Surface(modifier = Modifier.fillMaxSize()) {
        Column(Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Calendar", style = MaterialTheme.typography.headlineLarge)
            Text(if (PlatformCalendarGateway.available) "Offline preview · Synthetic calendar only" else "Read-only · Connection not enabled", style = MaterialTheme.typography.bodyMedium)
            if (!active) {
                Text(message)
                if (PlatformCalendarGateway.available) Button(enabled = !closing, onClick = { onOpen(day, zone) }) { Text("Open sample calendar") }
            } else if (events == null) {
                Text(message)
                TextButton(onClick = onLogout) { Text("Sign out") }
            } else if (event != null) {
                TextButton(onClick = { chosen = null }) { Text("Back to agenda") }
                Text(event.title, style = MaterialTheme.typography.headlineMedium)
                Text(event.interval(zone))
                if (!event.allDay) Text("Time zone: " + zone.id)
                Text("Calendar: " + event.calendarTitle)
                if (event.recurrenceUnsupported) Text("Recurring event · expansion not supported")
            } else {
                TextButton(onClick = onLogout) { Text("Sign out") }
                Text(dayLabel, style = MaterialTheme.typography.titleLarge)
                TextButton(onClick = { chooseDate = true }) { Text("Choose date") }
                if (chooseDate) {
                    ChooseDate(day, onDismiss = { chooseDate = false }) { selection ->
                        changeDay(selection.toEpochDay())
                        chooseDate = false
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(enabled = epoch > -25567L, onClick = { changeDay(epoch - 1) }) { Text("Previous day") }
                    OutlinedButton(enabled = epoch < 47846L, onClick = { changeDay(epoch + 1) }) { Text("Next day") }
                }
                TextButton(onClick = { zoneName = if (zoneName == "UTC") "America/New_York" else "UTC"; onRead(day, ZoneId.of(zoneName)) }) {
                    Text("Time zone: " + zone.id)
                }
                val visible = events.filter { it.overlaps(day, zone) }.sortedWith(compareBy<CalendarRow> { !it.allDay }.thenBy { it.start }.thenBy { it.id })
                if (visible.isEmpty()) Text("No events on this day.")
                for (row in visible) {
                    OutlinedCard(onClick = { chosen = row.stableKey }, modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp)) {
                            Text(row.title, style = MaterialTheme.typography.titleMedium)
                            Text(row.interval(zone))
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ChooseDate(day: LocalDate, onDismiss: () -> Unit, onSelect: (LocalDate) -> Unit) {
    // Material date-picker millis denote a UTC civil day, not an instant in the display zone.
    val state = rememberDatePickerState(initialSelectedDateMillis = day.toEpochDay() * 86_400_000L,
        yearRange = 1900..2100)
    DatePickerDialog(onDismissRequest = onDismiss, confirmButton = {
        TextButton(enabled = state.selectedDateMillis != null, onClick = {
            state.selectedDateMillis?.let { onSelect(LocalDate.ofEpochDay(Math.floorDiv(it, 86_400_000L))) }
        }) { Text("Show day") }
    }, dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }) {
        DatePicker(state)
    }
}
