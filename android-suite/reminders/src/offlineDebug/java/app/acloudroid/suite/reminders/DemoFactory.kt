package app.acloudroid.suite.reminders

import android.content.Context
import app.acloudroid.suite.jnibridge.*
import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.integration.*
import java.util.concurrent.atomic.AtomicBoolean

internal fun createDemoRuntime(context:Context):DemoRuntime? = SharedDemo(context.applicationContext)
private class SharedDemo(private val context:Context):DemoRuntime {
    private var storage:ScopedSecureStorage?=null
    private var client:JniBridgeClient?=null
    private val cancelled=AtomicBoolean(false)
    @Volatile private var token:BridgeCancellationToken?=null
    override fun open():Catalog? {
        if(cancelled.get())return null
        val s=ScopedSecureStorage.create(context,SecureService.REMINDERS,SessionRegion.GLOBAL).getOrNull()?:return null
        storage=s
        if(!s.coordinator.runColdStartCleanup().isSuccess||cancelled.get())return null
        val creation=JniBridgeClient.createScoped(ScopedBridgeConfig(service=ScopedService.REMINDERS,applicationId=context.packageName,region=BridgeRegion.GLOBAL),KeystoreBridgeStore(s.nativeCallback))
        val c=when(creation){is BridgeResult.Success->creation.value;else->return null}
        client=c
        val attempt=s.coordinator.authorizeSignInAttempt().getOrNull()?:return null
        val auth=c.openFixtureSessionBlocking(attempt.value)
        val generation=when(auth){is BridgeResult.Success->auth.value.summary.generation;else->return null}
        if(cancelled.get())return null
        val readToken=BridgeCancellationToken()
        token=readToken
        if(cancelled.get())readToken.cancel()
        val result=c.readScopedBlocking(generation,ScopedReadOperation.RemindersSnapshot,readToken)
        token=null
        val bytes=when(result){is BridgeResult.Success->result.value;else->return null}
        return try { if(cancelled.get())null else decodeCatalog(bytes) } finally { bytes.fill(0) }
    }
    override fun cancel() { cancelled.set(true); token?.cancel() }
    override fun cleanup():Boolean {
        val c=client
        if(c!=null){
            c.logoutBlocking()
            if(c.closeBridge() !is BridgeResult.Success)return false
            client=null
        }
        val s=storage?:return true
        if(!s.coordinator.logout().isSuccess)return false
        s.close()
        storage=null
        return true
    }
}
