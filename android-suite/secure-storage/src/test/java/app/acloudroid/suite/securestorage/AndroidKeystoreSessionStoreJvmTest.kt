package app.acloudroid.suite.securestorage

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * JVM unit tests using [JvmFakeKeystoreAeadProvider] and [FaultInjectingFileStorageOps].
 *
 * Clearly separated from real Android Keystore instrumentation tests under `src/androidTest`.
 */
class AndroidKeystoreSessionStoreJvmTest {
    @get:Rule
    val tempFolder: TemporaryFolder = TemporaryFolder()

    private fun newStore(
        dir: File = tempFolder.newFolder(),
        scope: String = AndroidKeystoreSessionStore.DEFAULT_SCOPE,
        fakeKeystore: JvmFakeKeystoreAeadProvider = JvmFakeKeystoreAeadProvider(),
        fileOps: FileStorageOps = PosixFileStorageOps(),
    ): AndroidKeystoreSessionStore = AndroidKeystoreSessionStore(
        storageDir = dir,
        scopeContext = AndroidKeystoreSessionStore.buildScopeContext(scope),
        cipherProvider = fakeKeystore,
        fileOps = fileOps,
    )

    private fun syntheticRecord(
        region: SessionRegion = SessionRegion.GLOBAL,
        dsid: String = "1234567890-synth",
        generation: Long = 7L,
        cookie: String = "X-APPLE-WEBAUTH-TOKEN=\"v=2:t=SYNTH_TOKEN_ONLY\"; X-APPLE-WEBAUTH-HSA-TRUST=\"hsa-synth\"",
        clientId: String = "550e8400-e29b-41d4-a716-446655440000",
    ): StoredSessionRecord = StoredSessionRecord.create(
        region = region,
        dsidUtf8 = dsid.toByteArray(Charsets.UTF_8),
        generation = generation,
        cookieHeaderUtf8 = cookie.toByteArray(Charsets.UTF_8),
        clientId = clientId,
    )

    @Test
    fun saveLoadRoundTripPersistsOnlyCiphertextWithFreshNoncesAndSurvivesRestart() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore)

        assertEquals(SessionStoreResult.Success(false), store.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), store.load())

        val dsidText = "9988776655-synth"
        val cookieText = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_SECRET_VALUE_A\"; X-APPLE-WEBAUTH-PCS-CloudKit=\"pcs-synth\""
        val clientId = "11111111-2222-4333-8444-555555555555"

        syntheticRecord(
            region = SessionRegion.MAINLAND_CHINA,
            dsid = dsidText,
            generation = 42L,
            cookie = cookieText,
            clientId = clientId,
        ).use { record ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(record))
        }

        val sessionFile = File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME)
        assertTrue(sessionFile.isFile)
        val firstEnvelope = sessionFile.readBytes()
        val rawAsString = String(firstEnvelope, Charsets.ISO_8859_1)
        assertFalse("DSID must not appear in plaintext on disk", rawAsString.contains(dsidText))
        assertFalse("Cookie must not appear in plaintext on disk", rawAsString.contains("SYNTH_SECRET_VALUE_A"))
        assertFalse("clientId must not appear in plaintext on disk", rawAsString.contains(clientId))

        // Saving again must produce a fresh 12-byte GCM IV/nonce.
        syntheticRecord(
            region = SessionRegion.MAINLAND_CHINA,
            dsid = dsidText,
            generation = 43L,
            cookie = cookieText,
            clientId = clientId,
        ).use { record ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(record))
        }
        val secondEnvelope = sessionFile.readBytes()
        val firstIv = firstEnvelope.copyOfRange(8, 20)
        val secondIv = secondEnvelope.copyOfRange(8, 20)
        assertFalse("Consecutive saves must use fresh nonces", firstIv.contentEquals(secondIv))

        // Simulate process restart with a fresh store instance over the same directory and keystore.
        val restartedStore = newStore(dir = dir, fakeKeystore = fakeKeystore)
        val loaded = restartedStore.load()
        assertTrue(loaded is SessionStoreResult.Success)
        val loadedRecord = loaded.getOrNull()
        assertNotNull(loadedRecord)
        loadedRecord!!.use { rec ->
            assertEquals(SessionRegion.MAINLAND_CHINA, rec.region)
            assertEquals(43L, rec.generation)
            assertEquals(clientId, rec.clientId)
            assertTrue(rec.dsid.contentEqualsConstantTime(dsidText.toByteArray(Charsets.UTF_8)))
            assertTrue(rec.cookieHeader.contentEqualsConstantTime(cookieText.toByteArray(Charsets.UTF_8)))
        }
    }

    @Test
    fun corruptTagCiphertextHeaderAndCrossScopeTransplantFailClosed() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val store = newStore(dir = dir, scope = "photos", fakeKeystore = fakeKeystore)

        syntheticRecord().use { record ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(record))
        }

        val sessionFile = File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME)
        val original = sessionFile.readBytes()

        // 1. Flip bit in GCM authentication tag (last byte).
        val badTag = original.copyOf()
        badTag[badTag.lastIndex] = (badTag[badTag.lastIndex].toInt() xor 0x01).toByte()
        sessionFile.writeBytes(badTag)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())

        // 2. Flip bit in ciphertext body.
        val badCiphertext = original.copyOf()
        badCiphertext[SessionEnvelope.HEADER_BYTES] =
            (badCiphertext[SessionEnvelope.HEADER_BYTES].toInt() xor 0x80).toByte()
        sessionFile.writeBytes(badCiphertext)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())

        // 3. Flip bit in IV.
        val badIv = original.copyOf()
        badIv[10] = (badIv[10].toInt() xor 0xFF).toByte()
        sessionFile.writeBytes(badIv)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())

        // 4. Tamper with envelope version.
        val badVersion = original.copyOf()
        badVersion[4] = 0x02
        sessionFile.writeBytes(badVersion)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())

        // 5. Truncated envelope.
        sessionFile.writeBytes(original.copyOf(16))
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())

        // 6. Oversized file exceeds MAX_ENVELOPE_BYTES.
        sessionFile.writeBytes(ByteArray(SessionEnvelope.MAX_ENVELOPE_BYTES + 1))
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())

        // 7. Cross-scope transplant (same ciphertext & key, different AAD scope).
        sessionFile.writeBytes(original)
        val otherScopeStore = newStore(dir = dir, scope = "drive", fakeKeystore = fakeKeystore)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), otherScopeStore.load())

        // Original scope still succeeds when original bytes are intact.
        store.load().getOrNull()!!.use { rec ->
            assertEquals(7L, rec.generation)
        }
    }

    @Test
    fun unavailableRevokedAndInvalidatedKeysFailClosedUntilCleanup() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore)

        syntheticRecord(generation = 1L).use { record ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(record))
        }

        // Keystore temporarily unavailable -> load and save fail closed without corrupting data.
        fakeKeystore.unavailable = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())
        syntheticRecord(generation = 2L).use { record ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(record))
        }
        fakeKeystore.unavailable = false

        // Original record is still intact after failed load/save while Keystore was unavailable.
        val recovered = store.load()
        assertTrue(recovered is SessionStoreResult.Success)
        val recoveredRecord = recovered.getOrNull()
        assertNotNull(recoveredRecord)
        recoveredRecord!!.use { rec ->
            assertEquals(1L, rec.generation)
        }

        // Keystore unavailable during cleanup -> fails closed with CleanupPending persisted until retry.
        fakeKeystore.unavailable = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), store.completeCleanup())
        assertEquals(SessionStoreResult.Success(true), store.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), store.load())
        syntheticRecord(generation = 2L).use { record ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(record))
        }
        fakeKeystore.unavailable = false

        // Retrying completeCleanup once Keystore recovers deletes the key and clears CleanupPending.
        assertEquals(SessionStoreResult.Success(Unit), store.completeCleanup())
        assertEquals(SessionStoreResult.Success(false), store.isCleanupPending())
        assertFalse(fakeKeystore.hasKey())

        // Fresh save after cleanup generates a new key.
        syntheticRecord(generation = 2L).use { record ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(record))
        }
        assertEquals(2, fakeKeystore.keyGenerationCount)

        // Permanently invalidated key -> load and save fail closed (never silently overwrite).
        fakeKeystore.invalidateKey()
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())
        syntheticRecord(generation = 3L).use { record ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(record))
        }

        // Explicit cleanup deletes ciphertext + invalidated key, then fresh save succeeds.
        assertEquals(SessionStoreResult.Success(Unit), store.markCleanupPending())
        assertEquals(SessionStoreResult.Success(Unit), store.completeCleanup())
        assertFalse(fakeKeystore.hasKey())

        syntheticRecord(generation = 3L).use { record ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(record))
        }
        assertEquals(3, fakeKeystore.keyGenerationCount)

        // External key revocation (alias missing) -> load fails closed without auto-creating a key.
        fakeKeystore.revokeKeyExternally()
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())
        assertFalse("load() must never auto-create a missing key", fakeKeystore.hasKey())
    }

    @Test
    fun interruptedSavePreservesPriorCommittedRecordAndIgnoresOrphanTempFile() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 10L).use { record ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(record))
        }

        // Simulate crash mid-save leaving an orphan temp file behind before atomic rename.
        faultOps.failWriteBeforeRenameForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        faultOps.leaveOrphanTempOnWriteFailure = true
        syntheticRecord(generation = 11L).use { record ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(record))
        }

        val orphanTemps = faultOps.listTempFiles(
            dir,
            AndroidKeystoreSessionStore.TEMP_PREFIX,
            AndroidKeystoreSessionStore.TEMP_SUFFIX,
        )
        assertEquals(1, orphanTemps.size)

        // Restarted store still loads the previously committed generation 10 cleanly.
        val restarted = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)
        restarted.load().getOrNull()!!.use { rec ->
            assertEquals(10L, rec.generation)
        }

        // Subsequent successful save sweeps the orphan temp file.
        syntheticRecord(generation = 12L).use { record ->
            assertEquals(SessionStoreResult.Success(Unit), restarted.saveAtomic(record))
        }
        assertTrue(
            faultOps.listTempFiles(
                dir,
                AndroidKeystoreSessionStore.TEMP_PREFIX,
                AndroidKeystoreSessionStore.TEMP_SUFFIX,
            ).isEmpty(),
        )
    }

    @Test
    fun interruptedLogoutAndCleanupRetriesFailClosedAcrossRestart() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 5L).use { record ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(record))
        }

        // Case 1: Marker write succeeds durably, then deleting session file fails mid-logout.
        faultOps.failDeleteForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), store.markCleanupPending())

        // Across restart, cleanup marker is active, load returns null, and save fails closed.
        val restarted = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)
        assertEquals(SessionStoreResult.Success(true), restarted.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), restarted.load())
        syntheticRecord(generation = 6L).use { record ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), restarted.saveAtomic(record))
        }

        // Case 2: completeCleanup fails on key deletion -> marker must remain persisted.
        fakeKeystore.failNextDelete = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), restarted.completeCleanup())
        assertEquals(SessionStoreResult.Success(true), restarted.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), restarted.load())

        // Case 3: completeCleanup fails on marker deletion -> marker still remains persisted.
        faultOps.failDeleteForFileName = AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), restarted.completeCleanup())
        assertEquals(SessionStoreResult.Success(true), restarted.isCleanupPending())

        // Case 4: Retry succeeds -> session file, key, and marker are all gone.
        assertEquals(SessionStoreResult.Success(Unit), restarted.completeCleanup())
        assertEquals(SessionStoreResult.Success(false), restarted.isCleanupPending())
        assertFalse(fakeKeystore.hasKey())
        assertFalse(File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())
        assertFalse(File(dir, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME).exists())

        // Fresh sign-in save now succeeds.
        syntheticRecord(generation = 7L).use { record ->
            assertEquals(SessionStoreResult.Success(Unit), restarted.saveAtomic(record))
        }
        restarted.load().getOrNull()!!.use { rec ->
            assertEquals(7L, rec.generation)
        }
    }

    @Test
    fun concurrentSaveLoadAndCleanupRacesRemainConsistent() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore)

        val executor = Executors.newFixedThreadPool(4)
        val startLatch = CountDownLatch(1)
        val doneLatch = CountDownLatch(4)
        val unexpectedFailure = AtomicReference<Throwable?>(null)
        val successfulLoads = AtomicInteger(0)

        try {
            // Thread 1: repeated saves
            executor.submit {
                try {
                    startLatch.await()
                    for (i in 1L..50L) {
                        syntheticRecord(generation = i).use { rec ->
                            val res = store.saveAtomic(rec)
                            // Either succeeds or fails closed with WRITE_FAILED while cleanup pending.
                            if (res is SessionStoreResult.Failure) {
                                assertEquals(SessionStoreError.WRITE_FAILED, res.error)
                            }
                        }
                    }
                } catch (t: Throwable) {
                    unexpectedFailure.compareAndSet(null, t)
                } finally {
                    doneLatch.countDown()
                }
            }

            // Thread 2: repeated loads
            executor.submit {
                try {
                    startLatch.await()
                    for (i in 1..60) {
                        val res = store.load()
                        assertTrue("Concurrent load must not observe corrupt state: $res", res is SessionStoreResult.Success)
                        res.getOrNull()?.use { rec ->
                            assertTrue(rec.generation in 1L..50L)
                            successfulLoads.incrementAndGet()
                        }
                    }
                } catch (t: Throwable) {
                    unexpectedFailure.compareAndSet(null, t)
                } finally {
                    doneLatch.countDown()
                }
            }

            // Thread 3: repeated logout cleanup cycles
            executor.submit {
                try {
                    startLatch.await()
                    for (i in 1..20) {
                        assertEquals(SessionStoreResult.Success(Unit), store.markCleanupPending())
                        assertEquals(SessionStoreResult.Success(Unit), store.completeCleanup())
                    }
                } catch (t: Throwable) {
                    unexpectedFailure.compareAndSet(null, t)
                } finally {
                    doneLatch.countDown()
                }
            }

            // Thread 4: cleanup pending polls
            executor.submit {
                try {
                    startLatch.await()
                    for (i in 1..60) {
                        val res = store.isCleanupPending()
                        assertTrue(res is SessionStoreResult.Success)
                    }
                } catch (t: Throwable) {
                    unexpectedFailure.compareAndSet(null, t)
                } finally {
                    doneLatch.countDown()
                }
            }

            startLatch.countDown()
            assertTrue("Race test timed out", doneLatch.await(30, TimeUnit.SECONDS))
            assertNull("Unexpected concurrent error: ${unexpectedFailure.get()}", unexpectedFailure.get())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun secretRedactionClosingAndValidationEnforced() {
        val dsid = "777888999-synth"
        val cookie = "X-APPLE-WEBAUTH-TOKEN=\"TOP_SECRET_SYNTH\""
        val clientId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        val record = syntheticRecord(dsid = dsid, cookie = cookie, clientId = clientId)

        val recordStr = record.toString()
        assertFalse(recordStr.contains(dsid))
        assertFalse(recordStr.contains("TOP_SECRET_SYNTH"))
        assertFalse(recordStr.contains(clientId))
        assertEquals("SecretBytes([REDACTED])", record.dsid.toString())
        assertEquals("SecretBytes([REDACTED])", record.cookieHeader.toString())

        // Closing wipes buffers and causes saveAtomic to fail closed.
        record.close()
        assertTrue(record.isClosed())
        assertTrue(record.dsid.isClosed())
        assertTrue(record.cookieHeader.isClosed())
        val store = newStore()
        assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(record))

        // Invalid store scopes rejected.
        for (badScope in listOf("", ".", "..", "../escape", "a/b", "a\\b", "space scope", "a".repeat(49))) {
            assertFalse("Scope '$badScope' must be rejected", AndroidKeystoreSessionStore.isValidStoreScope(badScope))
        }
        assertTrue(AndroidKeystoreSessionStore.isValidStoreScope("photos.v1_account-0"))

        // Invalid record fields rejected.
        assertThrowsIllegalArgument {
            syntheticRecord(generation = -1L)
        }
        assertThrowsIllegalArgument {
            syntheticRecord(dsid = "bad dsid!")
        }
        assertThrowsIllegalArgument {
            syntheticRecord(clientId = "bad/client")
        }
        assertThrowsIllegalArgument {
            syntheticRecord(cookie = "X-APPLE-WEBAUTH-TOKEN=abc\r\nInjected: 1")
        }
        assertThrowsIllegalArgument {
            syntheticRecord(cookie = "")
        }
    }

    @Test
    fun secretBytesUseBytesWipesTemporaryCopy() {
        val secret = SecretBytes.copyOf("synth-secret-bytes".toByteArray(Charsets.UTF_8))
        var capturedRef: ByteArray? = null
        secret.use { s ->
            s.useBytes { bytes ->
                capturedRef = bytes
                assertArrayEquals("synth-secret-bytes".toByteArray(Charsets.UTF_8), bytes)
            }
            assertNotNull(capturedRef)
            assertTrue("Temporary copy must be zeroed after useBytes", capturedRef!!.all { it == 0.toByte() })
        }
        assertTrue(secret.isClosed())
    }

    private fun assertThrowsIllegalArgument(block: () -> Unit) {
        try {
            block()
            throw AssertionError("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // Expected
        }
    }
}
