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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.theme.SuiteTheme
import java.io.IOException
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val events = try {
            assets.open("calendar.tsv").bufferedReader(Charsets.UTF_8).use { Agenda.parse(it.readText()) }
        } catch (_: IOException) { null } catch (_: IllegalArgumentException) { null }
        setContent { SuiteTheme(applyEdgeToEdge = true) { CalendarScreen(events) } }
    }
}

@Composable
private fun CalendarScreen(events: List<Agenda.Event>?) {
    var epoch by rememberSaveable { mutableLongStateOf(20891L) }
    var zoneName by rememberSaveable { mutableStateOf("America/New_York") }
    var chooseDate by rememberSaveable { mutableStateOf(false) }
    var chosen by rememberSaveable { mutableStateOf<String?>(null) }
    val day = LocalDate.ofEpochDay(epoch)
    val zone = ZoneId.of(zoneName)
    val event = events?.find { it.id == chosen }
    val dayLabel = day.format(DateTimeFormatter.ofPattern("EEEE, MMMM d, uuuu", Locale.ENGLISH))
    BackHandler(event != null) { chosen = null }
    Surface(modifier = Modifier.fillMaxSize()) {
        Column(Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Calendar", style = MaterialTheme.typography.headlineLarge)
            Text("Offline preview · Sample studio calendar", style = MaterialTheme.typography.bodyMedium)
            if (events == null) {
                Text("The sample calendar could not be loaded. No account is connected.")
            } else if (event != null) {
                TextButton(onClick = { chosen = null }) { Text("Back to agenda") }
                Text(event.title, style = MaterialTheme.typography.headlineMedium)
                Text(event.interval(zone))
                if (!event.allDay) Text("Time zone: " + zone.id)
                Text("Calendar: Studio (sample)")
            } else {
                Text(dayLabel, style = MaterialTheme.typography.titleLarge)
                TextButton(onClick = { chooseDate = true }) { Text("Choose date") }
                if (chooseDate) {
                    ChooseDate(day, onDismiss = { chooseDate = false }) { selection ->
                        epoch = selection.toEpochDay()
                        chooseDate = false
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(enabled = epoch > -25567L, onClick = { epoch-- }) { Text("Previous day") }
                    OutlinedButton(enabled = epoch < 47846L, onClick = { epoch++ }) { Text("Next day") }
                }
                TextButton(onClick = { zoneName = if (zoneName == "UTC") "America/New_York" else "UTC" }) {
                    Text("Time zone: " + zone.id)
                }
                val visible = Agenda.onDay(events, day, zone)
                if (visible.isEmpty()) Text("No events on this day.")
                for (row in visible) {
                    OutlinedCard(onClick = { chosen = row.id }, modifier = Modifier.fillMaxWidth()) {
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
