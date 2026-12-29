package app.acloudroid.suite.notes

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import app.acloudroid.suite.jnibridge.*
import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.integration.*
import kotlinx.coroutines.*

/** Only offlineDebug contains the synthetic runtime entry. No network or external account input. */
@Composable internal fun NotesEntry(lifecycle:Lifecycle) {
    val context=LocalContext.current.applicationContext
    var requested by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var cleanupFailed by remember { mutableStateOf(false) }
    var readFailed by remember { mutableStateOf(false) }
    var index by remember { mutableStateOf<NotesIndex?>(null) }
    val cancellation=remember { mutableStateOf<BridgeCancellationToken?>(null) }
    fun stop() {
        index=null
        cancellation.value?.cancel()
        requested=false
    }
    DisposableEffect(lifecycle) {
        val observer=LifecycleEventObserver { _, event -> if(event==Lifecycle.Event.ON_STOP) stop() }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer); cancellation.value?.cancel() }
    }
    LaunchedEffect(requested) {
        if(!requested) return@LaunchedEffect
        busy=true; readFailed=false
        var storage:ScopedSecureStorage?=null
        var client:JniBridgeClient?=null
        val token=BridgeCancellationToken()
        cancellation.value=token
        try {
            // Complete ownership acquisition on the worker even if disposal races it; finally
            // will always see any acquired handles and purge the app-specific session.
            val data=withContext(Dispatchers.IO+NonCancellable) {
                val scope=ScopedSecureStorage.create(context,SecureService.NOTES,SessionRegion.GLOBAL).getOrNull()
                    ?: return@withContext null
                storage=scope
                val epoch=scope.coordinator.runColdStartCleanup().getOrNull() ?: return@withContext null
                if(token.isCancelled()) return@withContext null
                val attempt=scope.coordinator.authorizeSignInAttempt(expectedEpoch=epoch).getOrNull()
                    ?: return@withContext null
                val created=JniBridgeClient.createScoped(
                    ScopedBridgeConfig(service=ScopedService.NOTES,applicationId=context.packageName,region=BridgeRegion.GLOBAL),
                    KeystoreBridgeStore(scope.nativeCallback)
                )
                val bridge=when(created) { is BridgeResult.Success -> created.value; else -> return@withContext null }
                client=bridge
                val auth=bridge.openFixtureSessionBlocking(attempt.value)
                val status=when(auth) { is BridgeResult.Success -> auth.value; else -> return@withContext null }
                if(token.isCancelled()) return@withContext null
                val response=bridge.readScopedBlocking(status.summary.generation,ScopedReadOperation.NotesSnapshot,token)
                val bytes=when(response) { is BridgeResult.Success -> response.value; else -> return@withContext null }
                try { if(token.isCancelled()) null else NotesIndex.decode(bytes) } finally { bytes.fill(0) }
            }
            if(requested && !token.isCancelled() && data!=null) {
                index=data
                awaitCancellation()
            } else if (requested) {
                readFailed=true
            }
        } finally {
            index=null
            val cleaned=withContext(NonCancellable+Dispatchers.IO) {
                val bridge=client
                val scope=storage
                var ok=true
                if (bridge!=null) {
                    if(bridge.logoutBlocking() !is BridgeResult.Success) ok=false
                    if(bridge.closeBridge() !is BridgeResult.Success) ok=false
                }
                if(scope!=null) {
                    if(!scope.coordinator.logout().isSuccess) ok=false
                    scope.close()
                }
                ok
            }
            cleanupFailed=!cleaned
            cancellation.value=null; busy=false; requested=false
        }
    }
    val current=index
    if(current!=null) NotesScreen(current,::stop)
    else Column(Modifier.padding(20.dp),verticalArrangement=Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.heading),style=MaterialTheme.typography.headlineLarge)
        Text(stringResource(R.string.offline))
        if(cleanupFailed) Text(stringResource(R.string.cleanup_failed))
        else if(readFailed) Text(stringResource(R.string.unavailable))
        if(busy) CircularProgressIndicator()
        else Button(onClick={requested=true},enabled=!cleanupFailed) {Text(stringResource(R.string.sample_open))}
    }
}
