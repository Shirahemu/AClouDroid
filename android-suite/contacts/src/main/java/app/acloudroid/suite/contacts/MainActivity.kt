package app.acloudroid.suite.contacts

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.theme.SuiteTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        // Only offlineDebug packages this asset. No fallback, network, IPC, or persistent state.
        val cards = if (BuildConfig.DEBUG && BuildConfig.FLAVOR == "offline") {
            try { assets.open("contacts.tsv").bufferedReader().use { Directory.parse(it.readText()) } }
            catch (_: java.io.IOException) { null }
        } else null
        setContent { SuiteTheme(applyEdgeToEdge = true) { Surface(Modifier.fillMaxSize()) { DirectoryScreen(cards) } } }
    }
}

@Composable
private fun DirectoryScreen(cards: List<Card>?) {
    var query by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<Card?>(null) }
    BackHandler(enabled = selected != null) { selected = null }
    Column(Modifier.safeDrawingPadding().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.title), style = MaterialTheme.typography.headlineLarge)
        if (cards == null) {
            Text(stringResource(R.string.disconnected))
            return@Column
        }
        Text(stringResource(R.string.preview))
        val card = selected
        if (card != null) {
            Text(card.name, style = MaterialTheme.typography.headlineMedium)
            Text(card.mail)
            OutlinedButton(onClick = { selected = null }) { Text(stringResource(R.string.back)) }
        } else {
            OutlinedTextField(value = query, onValueChange = { query = it.take(64) },
                label = { Text(stringResource(R.string.search)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
            val hits = Directory.search(cards, query)
            if (hits.isEmpty()) Text(stringResource(R.string.empty))
            LazyColumn {
                items(hits, key = { it.id }) { item ->
                    ListItem(headlineContent = { Text(item.name) },
                        modifier = Modifier.fillMaxWidth().clickable { selected = item })
                }
            }
        }
    }
}
