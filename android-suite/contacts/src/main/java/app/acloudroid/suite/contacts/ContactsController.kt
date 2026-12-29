package app.acloudroid.suite.contacts

import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.acloudroid.suite.runtime.ReadLifecycle
import java.util.concurrent.Executors

/** Activity-owned presentation. UI calls are main-thread only; native worker owns terminal outcomes. */
internal class ContactsController(private val gateway: ContactsGateway?) {
    private val gate = ReadLifecycle()
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val cancellationWorker = Executors.newSingleThreadExecutor()
    var phase by mutableStateOf(ReadLifecycle.Phase.INITIALIZING)
        private set
    var directory by mutableStateOf<NativeDirectory?>(null)
        private set
    var query by mutableStateOf("")
        private set
    var selectedId by mutableStateOf<String?>(null)
        private set
    var groupId by mutableStateOf<String?>(null)
        private set
    var readFailed by mutableStateOf(false)
        private set
    val hasDemo: Boolean get() = gateway != null

    init {
        if (gateway == null) { gate.initialized(true); sync() }
        else worker.execute {
            val clean = safe { gateway.initialize() } == true
            main.post { gate.initialized(clean); sync() }
        }
    }
    fun open() {
        if (!hasDemo || !gate.consent()) return
        val ticket = gate.beginRead() ?: return
        readFailed = false
        sync()
        worker.execute {
            val data = safe { gateway?.read() }
            main.post {
                if (gate.completeRead(ticket, data != null)) {
                    directory = data
                    readFailed = data == null
                    sync()
                    if (data == null) revoke()
                }
            }
        }
    }
    fun search(value: String) { if (directory != null) query = value.take(64) }
    fun select(id: String?) { selectedId = directory?.contacts?.firstOrNull { it.id == id }?.id }
    fun group(id: String?) { groupId = directory?.groups?.firstOrNull { it.id == id }?.id; selectedId = null }
    private fun clear() {
        directory = null; query = ""; selectedId = null; groupId = null
    }
    fun revoke() {
        if (!hasDemo || phase == ReadLifecycle.Phase.DISCONNECTED || phase == ReadLifecycle.Phase.CLOSED) return
        val ticket = gate.beginCleanup() ?: return
        clear()
        sync()
        // Native cancellation may enter JNI. Never do it synchronously on Android UI thread.
        val g = gateway ?: return
        val cancelled = cancellationWorker.submit { safe { g.requestCancel() } }
        worker.execute {
            // Do not unlock a new demo while an earlier cancel callback can still run.
            val clean = safe { cancelled.get(15, java.util.concurrent.TimeUnit.SECONDS); g.cleanup() } == true
            main.post { if (gate.completeCleanup(ticket, clean)) sync() }
        }
    }
    fun destroy() {
        gate.destroy()
        clear()
        sync()
        val g = gateway
        val cancelled = cancellationWorker.submit { safe { g?.requestCancel() } }
        worker.execute {
            safe { cancelled.get(15, java.util.concurrent.TimeUnit.SECONDS) }
            safe { g?.close() }
        }
        cancellationWorker.shutdown()
        worker.shutdown()
    }
    private fun sync() { phase = gate.phase }
    private fun <T> safe(action: () -> T): T? = try { action() } catch (_: Exception) { null } catch (_: LinkageError) { null }
}
