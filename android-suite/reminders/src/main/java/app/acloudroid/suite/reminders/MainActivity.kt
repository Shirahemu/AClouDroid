package app.acloudroid.suite.reminders

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.theme.SuiteTheme
import java.time.DateTimeException
import java.time.ZoneId
import androidx.compose.ui.platform.LocalConfiguration

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val data = try {
            snapshot { row, field -> ReminderNative.read(row, field) }
        } catch (_: LinkageError) { null }
          catch (_: IllegalArgumentException) { null }
          catch (_: DateTimeException) { null }
        setContent { SuiteTheme(applyEdgeToEdge = true) { RemindersScreen(data) } }
    }
}

@Composable
private fun RemindersScreen(data: List<Entry>?) {
    val locale = LocalConfiguration.current.locales[0]
    val titles = listOf(R.string.item_plant, R.string.item_label, R.string.item_shift_one,
        R.string.item_shift_two, R.string.item_notebook).map { stringResource(it) }
    val groups = listOf(R.string.group_studio, R.string.group_workshop).map { stringResource(it) }
    val lists = listOf(R.string.list_desk, R.string.list_supplies, R.string.list_schedule).map { stringResource(it) }
    val statusLabels = listOf(R.string.any_status, R.string.open, R.string.completed).map { stringResource(it) }
    var group by rememberSaveable { mutableIntStateOf(-1) }
    var list by rememberSaveable { mutableIntStateOf(-1) }
    var status by rememberSaveable { mutableIntStateOf(0) }
    // Never retain a search in a platform saved-state bundle.
    var query by remember { mutableStateOf("") }
    val entries = data?.select(group.takeIf { it >= 0 }, list.takeIf { it >= 0 }, Status.entries[status], query, titles::get)
    Surface(Modifier.fillMaxSize()) {
        LazyColumn(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(vertical = 12.dp)) {
            item {
                Text(stringResource(R.string.app_name), style = MaterialTheme.typography.headlineLarge)
                Text(stringResource(R.string.offline), style = MaterialTheme.typography.bodyMedium)
            }
            if (entries == null) {
                item { Text(stringResource(R.string.unavailable)) }
            } else {
                item { OutlinedTextField(query, { query = it.take(128) }, modifier = Modifier.fillMaxWidth(),
                    singleLine = true, label = { Text(stringResource(R.string.search)) }) }
                item { ChoiceRow(listOf(-1 to stringResource(R.string.all_groups)) + groups.mapIndexed { i, s -> i to s }, group) {
                    group = it; list = -1
                } }
                item { ChoiceRow(listOf(-1 to stringResource(R.string.all_lists)) + lists.mapIndexedNotNull { i, s ->
                    if (group < 0 || data.orEmpty().any { it.list == i && it.group == group }) i to s else null
                }, list) { list = it } }
                item { ChoiceRow(statusLabels.mapIndexed { i, s -> i to s }, status) { status = it } }
                if (entries.isEmpty()) item { Text(stringResource(R.string.empty)) }
                items(entries, key = { it.title }) { row ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(titles[row.title], style = MaterialTheme.typography.titleMedium)
                            Text(stringResource(R.string.breadcrumb, groups[row.group], lists[row.list]))
                            Text(stringResource(if (row.done) R.string.completed else R.string.open))
                            val whenDue = row.due.display(ZoneId.systemDefault(), locale)
                            Text(when {
                                whenDue == null -> stringResource(R.string.no_due)
                                row.due is Due.AllDay -> stringResource(R.string.all_day, whenDue)
                                else -> stringResource(R.string.due_at, whenDue)
                            })
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ChoiceRow(values: List<Pair<Int, String>>, selected: Int, choose: (Int) -> Unit) {
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        values.forEach { (id, name) ->
            FilterChip(selected = selected == id, onClick = { choose(id) }, label = { Text(name) })
        }
    }
}
