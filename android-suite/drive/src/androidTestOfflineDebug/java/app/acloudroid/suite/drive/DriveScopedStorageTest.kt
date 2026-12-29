package app.acloudroid.suite.drive

import android.Manifest
import android.content.pm.PackageManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.integration.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Actual app UID and Android Keystore, offline synthetic secrets only. */
@RunWith(AndroidJUnit4::class)
class DriveScopedStorageTest {
    @Test fun exactPackageRegionAttemptAndCleanup() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals("app.acloudroid.suite.drive",ctx.packageName)
        assertEquals(PackageManager.PERMISSION_DENIED,ctx.checkSelfPermission(Manifest.permission.INTERNET))
        assertTrue(ScopedSecureStorage.create(ctx,SecureService.PHOTOS, SessionRegion.GLOBAL) is IntegrationResult.Failure)
        val storage = ScopedSecureStorage.create(ctx, SecureService.DRIVE, SessionRegion.GLOBAL).getOrNull()!!
        storage.use { owner ->
            assertTrue(ScopedSecureStorage.create(ctx,SecureService.DRIVE, SessionRegion.MAINLAND_CHINA) is IntegrationResult.Failure)
            assertArrayEquals(byteArrayOf(NativeCallbackStatus.LOAD_TAG_READ_FAILED),owner.nativeCallback.load())
            assertTrue(owner.coordinator.runColdStartCleanup().isSuccess)
            val a = owner.coordinator.authorizeSignInAttempt().getOrNull()!!
            val b = owner.coordinator.authorizeSignInAttempt().getOrNull()!!
            fun save(attempt: Long, region: Int): Int {
                val dsid = "123456".toByteArray()
                val cookie = "fixture=value".toByteArray()
                val client = "fixture-drive".toByteArray()
                val status = owner.nativeCallback.saveAtomicForAttempt(attempt,region,1L,dsid,cookie,client)
                assertTrue(listOf(dsid,cookie,client).all { data -> data.all { it == 0.toByte() } })
                return status
            }
            assertEquals(NativeCallbackStatus.WRITE_FAILED,save(a.value,1))
            assertEquals(NativeCallbackStatus.WRITE_FAILED,save(b.value,2))
            assertEquals(NativeCallbackStatus.OK,save(b.value,1))
            assertTrue(owner.coordinator.logout().isSuccess)
            assertArrayEquals(byteArrayOf(0),owner.nativeCallback.load())
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN,owner.coordinator.currentSnapshot().state)
        }
    }
}
