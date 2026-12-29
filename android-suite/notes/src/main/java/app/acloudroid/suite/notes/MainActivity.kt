package app.acloudroid.suite.notes

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.theme.SuiteTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val index = resources.openRawResource(R.raw.notes_sample).bufferedReader().use { NotesIndex.parse(it.readText()) }
        setContent { SuiteTheme { NotesScreen(index) } }
    }
}

@Composable
internal fun NotesScreen(index: NotesIndex?) {
    // Ephemeral state only: no saved-state, cache, login, or cross-app data.
    var folder by remember { mutableStateOf<String?>(null) }
    var query by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<String?>(null) }
    val detail = index?.detail(selected)
    BackHandler(enabled = selected != null) { selected = null }
    Scaffold { inset ->
        Column(Modifier.padding(inset).fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(stringResource(R.string.heading), style = MaterialTheme.typography.headlineLarge)
            Text(stringResource(R.string.offline), style = MaterialTheme.typography.labelLarge)
            if (index == null) {
                Text(stringResource(R.string.unavailable))
            } else if (detail != null) {
                OutlinedButton(onClick = { selected = null }) { Text(stringResource(R.string.back)) }
                Text(detail.title, style = MaterialTheme.typography.headlineSmall)
                Text(stringResource(R.string.folder_label, detail.folder))
                Text(detail.body)
            } else {
                OutlinedTextField(value = query, onValueChange = { query = it.take(128) },
                    modifier = Modifier.fillMaxWidth(), singleLine = true,
                    label = { Text(stringResource(R.string.search)) })
                FilterChip(selected = folder == null, onClick = { folder = null },
                    label = { Text(stringResource(R.string.all_folders)) })
                index.folders.forEach { name ->
                    FilterChip(selected = folder == name, onClick = { folder = name }, label = { Text(name) })
                }
                val matches = index.search(folder, query)
                if (matches.isEmpty()) Text(stringResource(R.string.no_results))
                matches.forEach { note ->
                    OutlinedButton(onClick = { selected = note.id }, modifier = Modifier.fillMaxWidth()) { Text(note.title) }
                }
            }
        }
    }
}
