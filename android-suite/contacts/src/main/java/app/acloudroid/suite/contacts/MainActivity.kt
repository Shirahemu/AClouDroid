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
import app.acloudroid.suite.runtime.ReadLifecycle.Phase

class MainActivity : ComponentActivity() {
    private lateinit var controller: ContactsController
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.decorView.importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        controller = ContactsController(PlatformContactsGateway.create(applicationContext))
        setContent { SuiteTheme(applyEdgeToEdge = true) { Surface(Modifier.fillMaxSize()) { ContactsScreen(controller) } } }
    }
    override fun onStop() {
        super.onStop()
        if (::controller.isInitialized) controller.revoke()
    }
    override fun onDestroy() {
        if (::controller.isInitialized) controller.destroy()
        super.onDestroy()
    }
}

@Composable
private fun ContactsScreen(controller: ContactsController) {
    val directory = controller.directory
    val card = directory?.contacts?.firstOrNull { it.id == controller.selectedId }
    BackHandler(enabled = card != null) { controller.select(null) }
    Column(Modifier.safeDrawingPadding().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.title), style = MaterialTheme.typography.headlineLarge)
        if (directory == null) {
            Text(stringResource(R.string.disconnected))
            if (controller.hasDemo) {
                when (controller.phase) {
                    Phase.INITIALIZING, Phase.READING, Phase.CLEANING -> {
                        LinearProgressIndicator(Modifier.fillMaxWidth())
                        Text(stringResource(R.string.working))
                        if (controller.phase == Phase.READING) OutlinedButton(onClick = controller::revoke) { Text(stringResource(R.string.cancel)) }
                    }
                    Phase.CLEANUP_PENDING -> {
                        Text(stringResource(R.string.cleanup_pending))
                        Button(onClick = controller::revoke) { Text(stringResource(R.string.retry_cleanup)) }
                    }
                    Phase.DISCONNECTED -> {
                        if (controller.readFailed) Text(stringResource(R.string.read_failed))
                        Text(stringResource(R.string.demo_consent))
                        Button(onClick = controller::open) { Text(stringResource(R.string.open_demo)) }
                    }
                    else -> Unit
                }
            }
            return@Column
        }
        Text(stringResource(R.string.preview))
        OutlinedButton(onClick = controller::revoke) { Text(stringResource(R.string.sign_out)) }
        if (card != null) {
            OutlinedButton(onClick = { controller.select(null) }) { Text(stringResource(R.string.back)) }
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item { Text(card.name.ifBlank { stringResource(R.string.unnamed) }, style = MaterialTheme.typography.headlineMedium) }
                if (card.organization.isNotBlank()) item { Text(card.organization) }
                items(card.phones) { field -> DisplayValue(field, R.string.phone) }
                items(card.emails) { field -> DisplayValue(field, R.string.email) }
                items(card.addresses) { field -> DisplayValue(field, R.string.address) }
            }
        } else {
            OutlinedTextField(value = controller.query, onValueChange = controller::search,
                label = { Text(stringResource(R.string.search)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
            var groupsExpanded by remember { mutableStateOf(false) }
            Box {
                OutlinedButton(onClick = { groupsExpanded = true }) {
                    Text(directory.groups.firstOrNull { it.id == controller.groupId }?.name ?: stringResource(R.string.all_groups))
                }
                DropdownMenu(expanded = groupsExpanded, onDismissRequest = { groupsExpanded = false }) {
                    DropdownMenuItem(text = { Text(stringResource(R.string.all_groups)) }, onClick = { controller.group(null); groupsExpanded = false })
                    directory.groups.forEach { group ->
                        DropdownMenuItem(text = { Text(group.name.ifBlank { stringResource(R.string.unnamed_group) }) }, onClick = { controller.group(group.id); groupsExpanded = false })
                    }
                }
            }
            val hits = directory.search(controller.query, controller.groupId)
            if (hits.isEmpty()) Text(stringResource(R.string.empty))
            LazyColumn {
                items(hits, key = { it.id }) { item ->
                    ListItem(headlineContent = { Text(item.name.ifBlank { stringResource(R.string.unnamed) }) },
                        modifier = Modifier.fillMaxWidth().clickable { controller.select(item.id) })
                }
            }
        }
    }
}

@Composable private fun DisplayValue(field: NativeValue, defaultLabel: Int) {
    Text(field.label.ifBlank { stringResource(defaultLabel) }, style = MaterialTheme.typography.labelLarge)
    Text(field.value)
}
