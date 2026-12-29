package app.acloudroid.suite.jnibridge

import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Must run against stage3-fixture cdylib with -Xcheck:jni; never claims device proof. */
class ScopedFixtureHostSmokeTest {
    private class Store : BridgeSessionStore {
        var active = false
        var pending = false
        override fun saveAtomicForAttempt(attemptId:Long, record:BridgeStoredSessionRecord):BridgeStoreResult<Unit> {
            require(attemptId==1L && !active)
            active=true;return BridgeStoreResult.Success(Unit)
        }
        override fun saveActiveRefresh(expectedGeneration:Long,record:BridgeStoredSessionRecord)=BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED)
        override fun load():BridgeStoreResult<BridgeStoredSessionRecord?> = BridgeStoreResult.Success(null)
        override fun markCleanupPending():BridgeStoreResult<Unit>{pending=true;return BridgeStoreResult.Success(Unit)}
        override fun completeCleanup():BridgeStoreResult<Unit>{pending=false;active=false;return BridgeStoreResult.Success(Unit)}
        override fun isCleanupPending()=BridgeStoreResult.Success(pending)
    }

    @Test fun sixServicesShareActualNativeSessionAndRejectWrongServiceAndStaleGeneration() {
        assumeTrue("Dedicated fixture runtime job required",System.getProperty("acloudroid.jni.requireFixtureTest")=="true")
        val ops=listOf(
            ScopedService.PHOTOS to ScopedReadOperation.PhotosLibraryPage(),
            ScopedService.DRIVE to ScopedReadOperation.DriveListFolder("FOLDER::com.apple.CloudDocs::root"),
            ScopedService.NOTES to ScopedReadOperation.NotesSnapshot,
            ScopedService.CALENDAR to ScopedReadOperation.CalendarList("2027-03-14","UTC"),
            ScopedService.CONTACTS to ScopedReadOperation.ContactsStartup,
            ScopedService.REMINDERS to ScopedReadOperation.RemindersSnapshot
        )
        for ((service,op) in ops) {
            val store=Store()
            val opened=JniBridgeClient.createScoped(ScopedBridgeConfig(service,"app.acloudroid.suite."+service.name.lowercase(java.util.Locale.ROOT),BridgeRegion.GLOBAL),store)
            assertTrue("scope create failed for $service",opened is BridgeResult.Success)
            (opened as BridgeResult.Success).value.use { client ->
                val result=client.openFixtureSessionBlocking(1)
                assertTrue("fixture auth failed for $service",result is BridgeResult.Success)
                val generation=(result as BridgeResult.Success).value.summary.generation
                assertTrue(store.active)
                assertTrue("domain read failed for $service",client.readScopedBlocking(generation,op) is BridgeResult.Success)
                val wrong=if(service==ScopedService.CONTACTS) ScopedReadOperation.NotesSnapshot else ScopedReadOperation.ContactsStartup
                assertTrue(client.readScopedBlocking(generation,wrong) is BridgeResult.Failure)
                assertTrue(client.readScopedBlocking(generation+1,op) is BridgeResult.Failure)
                assertTrue(client.logoutBlocking() is BridgeResult.Success)
                assertFalse(store.active)
            }
        }
    }
}
