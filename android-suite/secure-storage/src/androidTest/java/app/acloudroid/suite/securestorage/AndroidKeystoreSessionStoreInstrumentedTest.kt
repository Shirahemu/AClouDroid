package app.acloudroid.suite.securestorage

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import javax.crypto.SecretKey

/**
 * **REAL ANDROID INSTRUMENTATION TESTS** — exercises the genuine `AndroidKeyStore` provider
 * and private `context.noBackupFilesDir` storage on an Android device or emulator.
 *
 * Clearly separated from JVM fake tests under `src/test`. Uses synthetic fixtures only.
 */
@RunWith(AndroidJUnit4::class)
class AndroidKeystoreSessionStoreInstrumentedTest {
    private val testScope = "instrumented-synth-test"
    private val keyAlias = "app.acloudroid.suite.securestorage.v1.$testScope"

    private fun targetContext() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun storeDir(): File = File(
        File(targetContext().noBackupFilesDir, AndroidKeystoreSessionStore.ROOT_SUBDIR),
        testScope,
    )

    private fun syntheticRecord(generation: Long): StoredSessionRecord = StoredSessionRecord.create(
        region = SessionRegion.GLOBAL,
        dsidUtf8 = "20260001-synth-android".toByteArray(Charsets.UTF_8),
        generation = generation,
        cookieHeaderUtf8 = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_ANDROID_KEYSTORE_TOKEN\"; X-APPLE-WEBAUTH-HSA-TRUST=\"hsa-synth\""
            .toByteArray(Charsets.UTF_8),
        clientId = "123e4567-e89b-42d3-a456-426614174000",
    )

    @After
    fun tearDown() {
        val store = AndroidKeystoreSessionStore.create(targetContext(), testScope)
        store.markCleanupPending()
        store.completeCleanup()
        storeDir().deleteRecursively()
    }

    @Test
    fun realKeystoreEncryptsInNoBackupDirWithNonExportablePerAppKeyAndFreshNonces() {
        val context = targetContext()
        val store = AndroidKeystoreSessionStore.create(context, testScope)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        // Verify per-app key exists in real AndroidKeyStore and cannot be exported.
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertTrue(ks.containsAlias(keyAlias))
        val entry = ks.getEntry(keyAlias, null) as KeyStore.SecretKeyEntry
        val secretKey: SecretKey = entry.secretKey
        assertNull("AndroidKeyStore key material must not be exportable", secretKey.encoded)

        // Verify ciphertext file resides in private noBackupFilesDir and contains no plaintext.
        val sessionFile = File(storeDir(), AndroidKeystoreSessionStore.SESSION_FILE_NAME)
        assertTrue(sessionFile.isFile)
        val firstBytes = sessionFile.readBytes()
        val rawStr = String(firstBytes, Charsets.ISO_8859_1)
        assertFalse(rawStr.contains("SYNTH_ANDROID_KEYSTORE_TOKEN"))
        assertFalse(rawStr.contains("20260001-synth-android"))

        // Second save generates a fresh 12-byte IV.
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }
        val secondBytes = sessionFile.readBytes()
        assertFalse(
            "Consecutive Keystore saves must use fresh 12-byte IVs",
            firstBytes.copyOfRange(8, 20).contentEquals(secondBytes.copyOfRange(8, 20)),
        )

        // Fresh store instance (simulating process restart) decrypts cleanly.
        val restarted = AndroidKeystoreSessionStore.create(context, testScope)
        val loaded = restarted.load()
        assertTrue(loaded is SessionStoreResult.Success)
        val rec = loaded.getOrNull()
        assertNotNull(rec)
        rec!!.use {
            assertEquals(SessionRegion.GLOBAL, it.region)
            assertEquals(2L, it.generation)
            assertTrue(
                it.cookieHeader.contentEqualsConstantTime(
                    "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_ANDROID_KEYSTORE_TOKEN\"; X-APPLE-WEBAUTH-HSA-TRUST=\"hsa-synth\""
                        .toByteArray(Charsets.UTF_8),
                ),
            )
        }
    }

    @Test
    fun realKeystoreCorruptTagRevokedKeyAndCleanupMarkerFailClosed() {
        val context = targetContext()
        val store = AndroidKeystoreSessionStore.create(context, testScope)

        syntheticRecord(generation = 10L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        val sessionFile = File(storeDir(), AndroidKeystoreSessionStore.SESSION_FILE_NAME)
        val validBytes = sessionFile.readBytes()

        // Corrupt GCM tag -> fail closed with READ_FAILED.
        val badTag = validBytes.copyOf()
        badTag[badTag.lastIndex] = (badTag[badTag.lastIndex].toInt() xor 0x01).toByte()
        sessionFile.writeBytes(badTag)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())

        // Restore valid ciphertext, then revoke/delete the Keystore alias externally -> READ_FAILED.
        sessionFile.writeBytes(validBytes)
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        ks.deleteEntry(keyAlias)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())
        assertFalse("load() must not recreate a deleted Keystore key", ks.containsAlias(keyAlias))

        // Cleanup marker blocks load and save across fresh store instances until completeCleanup.
        assertEquals(SessionStoreResult.Success(Unit), store.markCleanupPending())
        val restarted = AndroidKeystoreSessionStore.create(context, testScope)
        assertEquals(SessionStoreResult.Success(true), restarted.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), restarted.load())
        syntheticRecord(generation = 11L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), restarted.saveAtomic(rec))
        }

        // Complete cleanup removes marker and key, allowing fresh sign-in save.
        assertEquals(SessionStoreResult.Success(Unit), restarted.completeCleanup())
        assertEquals(SessionStoreResult.Success(false), restarted.isCleanupPending())
        assertFalse(ks.containsAlias(keyAlias))
        syntheticRecord(generation = 12L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), restarted.saveAtomic(rec))
        }
    }
}
