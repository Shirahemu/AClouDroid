package app.acloudroid.suite.photos

import android.Manifest
import android.content.pm.PackageManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.acloudroid.suite.jnibridge.*
import app.acloudroid.suite.photos.data.PhotosBridgeStore
import app.acloudroid.suite.securestorage.integration.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Runs on ART, using the installed app's private Keystore and the cdylib bundled in its APK.
 * No account or sign-in. The target must lack INTERNET; the scope is test-only. */
@RunWith(AndroidJUnit4::class)
class PhotosIntegratedNativeTest {
    @Test fun realPackagedBridgeAndSecureStoreAgreeWithoutAccountOrNetworkPermission() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals("app.acloudroid.suite.photos", ctx.packageName)
        assertEquals(PackageManager.PERMISSION_DENIED, ctx.checkSelfPermission(Manifest.permission.INTERNET))
        val scope = "photos_art_fixture"
        val key = KeystoreSessionAdapter.create(ctx, scope)
        val owner = ColdStartSessionCoordinator.createSingleOwner(ctx, key, emptyList(), scope)
        assertTrue(owner is IntegrationResult.Success)
        val coordinator = (owner as IntegrationResult.Success).value
        try {
            assertTrue(coordinator.runColdStartCleanup() is IntegrationResult.Success)
            val store = PhotosBridgeStore(KeystoreNativeCallbackAdapter(coordinator, key))
            val result = JniBridgeClient.create(JniBridgeConfig(BridgeRegion.GLOBAL), store)
            assertTrue(result is BridgeResult.Success)
            (result as BridgeResult.Success).value.use { client ->
                assertEquals(BridgeConstants.JNI_ABI_MAJOR, client.handshake.abiMajor)
                assertTrue(client.getStatus() is BridgeResult.Success)
                assertEquals(BridgeStoreResult.Success(null), store.load())
                val a = (coordinator.authorizeSignInAttempt() as IntegrationResult.Success).value
                val b = (coordinator.authorizeSignInAttempt() as IntegrationResult.Success).value
                BridgeStoredSessionRecord(BridgeRegion.GLOBAL, ZeroizableBytes.copyOf("12345".toByteArray()),
                    1L, ZeroizableBytes.copyOf("fixture=value".toByteArray()), "fixture-art").use { record ->
                    assertTrue(store.saveAtomicForAttempt(a.value, record) is BridgeStoreResult.Failure)
                    assertTrue(store.saveActiveRefresh(2L, record) is BridgeStoreResult.Failure)
                    assertEquals(BridgeStoreResult.Success(Unit), store.saveAtomicForAttempt(b.value, record))
                }
            }
        } finally {
            try { assertTrue(coordinator.logout() is IntegrationResult.Success) }
            finally { coordinator.close() }
        }
    }
}
