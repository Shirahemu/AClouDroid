package app.acloudroid.suite.contacts

import android.content.Context
import app.acloudroid.suite.jnibridge.*
import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.integration.*

/** Compiled into offlineDebug only. No real credential inputs, network or fallback DTO. */
internal object PlatformContactsGateway {
    fun create(context: Context): ContactsGateway = NativeContactsGateway(context.applicationContext)
}
private class NativeContactsGateway(private val context: Context) : ContactsGateway {
    private var storage: ScopedSecureStorage? = null
    @Volatile private var client: JniBridgeClient? = null
    private val cancellationRequested = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile private var token: BridgeCancellationToken? = null

    override fun initialize(): Boolean {
        val secure = storage ?: ScopedSecureStorage.create(context, SecureService.CONTACTS, SessionRegion.GLOBAL).getOrNull()
            ?.also { storage = it } ?: return false
        return secure.coordinator.runColdStartCleanup().isSuccess
    }

    override fun read(): NativeDirectory? {
        if (cancellationRequested.get()) return null
        val secure = storage ?: return null
        val attempt = secure.coordinator.authorizeSignInAttempt().getOrNull() ?: return null
        val bridge = (JniBridgeClient.createScoped(
            ScopedBridgeConfig(service = ScopedService.CONTACTS, applicationId = context.packageName, region = BridgeRegion.GLOBAL),
            KeystoreBridgeStore(secure.nativeCallback)
        ) as? BridgeResult.Success)?.value ?: return null
        client = bridge
        if (cancellationRequested.get()) return null
        val status = (bridge.openFixtureSessionBlocking(attempt.value) as? BridgeResult.Success)?.value ?: return null
        val cancellation = BridgeCancellationToken()
        token = cancellation
        if (cancellationRequested.get()) cancellation.cancel()
        return try {
            val result = bridge.readScopedBlocking(status.summary.generation, ScopedReadOperation.ContactsStartup, cancellation)
            val raw = (result as? BridgeResult.Success)?.value ?: return null
            try {
                val text = Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(raw)).toString()
                NativeDirectory.parse(text)
            } finally { raw.fill(0) }
        } finally { token = null }
    }
    override fun requestCancel() {
        cancellationRequested.set(true)
        val current = token
        if (current != null) current.cancel() else client?.cancelSignIn()
    }

    override fun cleanup(): Boolean {
        val bridge = client
        if (bridge != null) {
            // A failed logout/close is not interpreted as successful cleanup.
            if (bridge.logoutBlocking() !is BridgeResult.Success) {
                if (bridge.closeBridge() !is BridgeResult.Success) return false
                client = null
                // Native teardown is proven; local cleanup still needs confirmation.
                return false
            }
            if (bridge.closeBridge() !is BridgeResult.Success) return false
            client = null
        }
        val secure = storage ?: return initialize().also { if (it) cancellationRequested.set(false) }
        return secure.coordinator.logout().isSuccess.also { if (it) cancellationRequested.set(false) }
    }
    override fun close() {
        // Never release a Kotlin store owner while native close has not proven drain:
        // the callback and scope stay quarantined until safe recovery/process restart.
        val clean = cleanup()
        if (client != null) return
        if (!clean && storage?.coordinator?.retryCleanup()?.isSuccess != true) return
        storage?.close()
        storage = null
    }
}
