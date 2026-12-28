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
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.Future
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
        faultOps.failNextStagingWrite = true
        faultOps.leaveOrphanTempOnStagingFailure = true
        val replaceBeforeStagingFail = faultOps.replaceCountForSessionFile.get()
        syntheticRecord(generation = 11L).use { record ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(record))
        }
        assertEquals(
            "Pre-rename staging failure must never invoke atomic replace",
            replaceBeforeStagingFail,
            faultOps.replaceCountForSessionFile.get(),
        )

        val orphanTemps = faultOps.listTempFiles(
            dir,
            AndroidKeystoreSessionStore.TEMP_PREFIX,
            AndroidKeystoreSessionStore.TEMP_SUFFIX,
        )
        assertEquals(1, orphanTemps.size)

        // Pre-arming commit.intent fails -> replace must NEVER run and prior record stays unchanged.
        faultOps.failWriteBeforeRenameForFileName = AndroidKeystoreSessionStore.INTENT_MARKER_FILE_NAME
        val replaceBeforePreArmFail = faultOps.replaceCountForSessionFile.get()
        syntheticRecord(generation = 11L).use { record ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(record))
        }
        assertEquals(
            "Failed intent pre-arm must never invoke atomic replace",
            replaceBeforePreArmFail,
            faultOps.replaceCountForSessionFile.get(),
        )
        assertFalse(File(dir, AndroidKeystoreSessionStore.INTENT_MARKER_FILE_NAME).exists())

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
        CanonicalScopeRegistry.clearInProcessQuarantine(dir)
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

    @Test
    fun twoInstanceSaveVsMarkAndCompleteCleanupSerializedWithBarriers() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val opsA = FaultInjectingFileStorageOps()
        val opsB = FaultInjectingFileStorageOps()
        val storeA = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = opsA)
        val storeB = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = opsB)
        val executor = Executors.newFixedThreadPool(2)

        try {
            // Phase 1: storeA holds canonical lock inside saveAtomic; storeB.markCleanupPending must wait.
            val enteredSave = CountDownLatch(1)
            val releaseSave = CountDownLatch(1)
            opsA.onBeforeReplaceAtomic = { target ->
                if (target.name == AndroidKeystoreSessionStore.SESSION_FILE_NAME) {
                    enteredSave.countDown()
                    assertTrue(releaseSave.await(10, TimeUnit.SECONDS))
                }
            }

            val saveFuture: Future<SessionStoreResult<Unit>> = executor.submit<SessionStoreResult<Unit>> {
                syntheticRecord(generation = 1L).use { rec -> storeA.saveAtomic(rec) }
            }
            assertTrue("storeA must enter saveAtomic", enteredSave.await(10, TimeUnit.SECONDS))

            val markFuture: Future<SessionStoreResult<Unit>> = executor.submit<SessionStoreResult<Unit>> {
                storeB.markCleanupPending()
            }
            awaitCanonicalLockContention(dir)
            assertFalse("storeB.markCleanupPending must block until storeA releases lock", markFuture.isDone)

            releaseSave.countDown()
            assertEquals(SessionStoreResult.Success(Unit), saveFuture.get(10, TimeUnit.SECONDS))
            assertEquals(SessionStoreResult.Success(Unit), markFuture.get(10, TimeUnit.SECONDS))
            opsA.onBeforeReplaceAtomic = null

            assertEquals(SessionStoreResult.Success(true), storeA.isCleanupPending())
            assertEquals(SessionStoreResult.Success(null), storeA.load())
            assertFalse(File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())

            // Reset cleanly and seed generation 2 for Phase 2.
            assertEquals(SessionStoreResult.Success(Unit), storeB.completeCleanup())
            syntheticRecord(generation = 2L).use { rec ->
                assertEquals(SessionStoreResult.Success(Unit), storeA.saveAtomic(rec))
            }

            // Phase 2: storeB holds canonical lock inside markCleanupPending (after marker written);
            // storeA.saveAtomic must block and then fail closed with WRITE_FAILED without creating a file.
            val enteredMark = CountDownLatch(1)
            val releaseMark = CountDownLatch(1)
            opsB.onAfterWriteAtomic = { target ->
                if (target.name == AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME) {
                    enteredMark.countDown()
                    assertTrue(releaseMark.await(10, TimeUnit.SECONDS))
                }
            }

            val markFuture2: Future<SessionStoreResult<Unit>> = executor.submit<SessionStoreResult<Unit>> {
                storeB.markCleanupPending()
            }
            assertTrue("storeB must write cleanup marker", enteredMark.await(10, TimeUnit.SECONDS))

            val saveFuture2: Future<SessionStoreResult<Unit>> = executor.submit<SessionStoreResult<Unit>> {
                syntheticRecord(generation = 3L).use { rec -> storeA.saveAtomic(rec) }
            }
            awaitCanonicalLockContention(dir)
            assertFalse("storeA.saveAtomic must block until storeB finishes markCleanupPending", saveFuture2.isDone)

            releaseMark.countDown()
            assertEquals(SessionStoreResult.Success(Unit), markFuture2.get(10, TimeUnit.SECONDS))
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), saveFuture2.get(10, TimeUnit.SECONDS))
            opsB.onAfterWriteAtomic = null

            assertEquals(SessionStoreResult.Success(true), storeA.isCleanupPending())
            assertFalse(
                "Failed save must not recreate session file after cleanup",
                File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists(),
            )

            // Phase 3: storeB holds canonical lock inside completeCleanup (mid-deleteKey);
            // storeA.saveAtomic must wait until key + marker deletion finish, then succeed cleanly.
            val enteredDeleteKey = CountDownLatch(1)
            val releaseDeleteKey = CountDownLatch(1)
            val barrierCipher = object : AeadCipherProvider by fakeKeystore {
                override fun deleteKey() {
                    enteredDeleteKey.countDown()
                    assertTrue(releaseDeleteKey.await(10, TimeUnit.SECONDS))
                    fakeKeystore.deleteKey()
                }
            }
            val storeBWithKeyBarrier = AndroidKeystoreSessionStore(
                storageDir = dir,
                scopeContext = AndroidKeystoreSessionStore.buildScopeContext(AndroidKeystoreSessionStore.DEFAULT_SCOPE),
                cipherProvider = barrierCipher,
                fileOps = opsB,
            )

            val completeFuture: Future<SessionStoreResult<Unit>> = executor.submit<SessionStoreResult<Unit>> {
                storeBWithKeyBarrier.completeCleanup()
            }
            assertTrue("storeB must enter deleteKey", enteredDeleteKey.await(10, TimeUnit.SECONDS))

            val saveFuture3: Future<SessionStoreResult<Unit>> = executor.submit<SessionStoreResult<Unit>> {
                syntheticRecord(generation = 4L).use { rec -> storeA.saveAtomic(rec) }
            }
            awaitCanonicalLockContention(dir)
            assertFalse("storeA.saveAtomic must block until completeCleanup finishes", saveFuture3.isDone)

            releaseDeleteKey.countDown()
            assertEquals(SessionStoreResult.Success(Unit), completeFuture.get(10, TimeUnit.SECONDS))
            assertEquals(SessionStoreResult.Success(Unit), saveFuture3.get(10, TimeUnit.SECONDS))

            storeB.load().getOrNull()!!.use { rec ->
                assertEquals(4L, rec.generation)
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun ioErrorsOnMarkerCheckAndFileReadFailClosedAndRejectNonRegularEntries() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        // 1. IO error probing cleanup.pending or commit.intent must fail closed WITHOUT calling decrypt.
        val decryptsBefore = fakeKeystore.decryptCallCount
        faultOps.failProbeForFileName = AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.isCleanupPending())
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())
        assertEquals(decryptsBefore, fakeKeystore.decryptCallCount)
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(rec))
        }
        faultOps.failProbeForFileName = AndroidKeystoreSessionStore.INTENT_MARKER_FILE_NAME
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.isCleanupPending())
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())
        assertEquals(decryptsBefore, fakeKeystore.decryptCallCount)
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(rec))
        }
        faultOps.failProbeForFileName = null

        // 2. IO error reading session file must fail closed with READ_FAILED (NOT Success(null)).
        faultOps.failReadForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), store.load())
        faultOps.failReadForFileName = null

        // 3. Real PosixFileStorageOps: parent path is a regular file (ENOTDIR) -> fails closed.
        val notADirFile = tempFolder.newFile("regular-file-not-dir")
        val enotdirStore = newStore(dir = notADirFile, fakeKeystore = fakeKeystore)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), enotdirStore.isCleanupPending())
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), enotdirStore.load())
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), enotdirStore.saveAtomic(rec))
        }

        // 4. Real PosixFileStorageOps: symlink at cleanup.pending -> NOFOLLOW_LINKS rejects fail closed.
        val symlinkDir = tempFolder.newFolder()
        val dummyTarget = tempFolder.newFile("symlink-target")
        Files.createSymbolicLink(
            File(symlinkDir, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME).toPath(),
            dummyTarget.toPath(),
        )
        val symlinkMarkerStore = newStore(dir = symlinkDir, fakeKeystore = fakeKeystore)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), symlinkMarkerStore.isCleanupPending())
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), symlinkMarkerStore.load())
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), symlinkMarkerStore.saveAtomic(rec))
        }

        // 5. Real PosixFileStorageOps: symlink at session.v1.enc -> NOFOLLOW_LINKS rejects fail closed.
        val symlinkSessionDir = tempFolder.newFolder()
        Files.createSymbolicLink(
            File(symlinkSessionDir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).toPath(),
            dummyTarget.toPath(),
        )
        val symlinkSessionStore = newStore(dir = symlinkSessionDir, fakeKeystore = fakeKeystore)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), symlinkSessionStore.load())
    }

    @Test
    fun postRenameDirFsyncFailureQuarantinesFailClosedAcrossRestart() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        // Inject post-rename directory fsync failure: Files.move replaced session.v1.enc, then fsync fails.
        faultOps.failPostRenameFsyncForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN), store.saveAtomic(rec))
        }

        // Immediate fail-closed quarantine in-process: must NOT decrypt or expose uncommitted generation 2.
        val decryptsBefore = fakeKeystore.decryptCallCount
        assertEquals(SessionStoreResult.Success(true), store.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), store.load())
        assertEquals("load() must not call decrypt when quarantined/pending", decryptsBefore, fakeKeystore.decryptCallCount)
        assertFalse("Quarantine must destroy Keystore key alias", fakeKeystore.hasKeyUnchecked())
        syntheticRecord(generation = 3L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(rec))
        }
        assertTrue(
            "Quarantine must persist cleanup.pending on disk",
            File(dir, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME).isFile,
        )
        assertFalse(
            "Quarantine must remove uncertainly committed session file",
            File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists(),
        )

        // Simulate real process restart by clearing in-process quarantine flag.
        CanonicalScopeRegistry.clearInProcessQuarantine(dir)
        val restarted = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)
        assertEquals(SessionStoreResult.Success(true), restarted.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), restarted.load())
        assertEquals("Restarted load() must not call decrypt when marker pending", decryptsBefore, fakeKeystore.decryptCallCount)
        syntheticRecord(generation = 3L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), restarted.saveAtomic(rec))
        }

        // Explicit completeCleanup recovers cleanly.
        assertEquals(SessionStoreResult.Success(Unit), restarted.completeCleanup())
        assertEquals(SessionStoreResult.Success(false), restarted.isCleanupPending())
        assertFalse(fakeKeystore.hasKeyUnchecked())

        syntheticRecord(generation = 3L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), restarted.saveAtomic(rec))
        }
        restarted.load().getOrNull()!!.use { rec ->
            assertEquals(3L, rec.generation)
        }
    }

    @Test
    fun intentDeletionFailureReturnsCommitUncertainAndQuarantinesWithoutDecrypt() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        // Durable replace of session.v1.enc succeeds, then deleting commit.intent fails -> COMMIT_UNCERTAIN.
        faultOps.failDeleteForFileName = AndroidKeystoreSessionStore.INTENT_MARKER_FILE_NAME
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN), store.saveAtomic(rec))
        }

        val decryptsBefore = fakeKeystore.decryptCallCount
        assertEquals(SessionStoreResult.Success(true), store.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), store.load())
        assertEquals("load() must not call decrypt when intent/cleanup pending", decryptsBefore, fakeKeystore.decryptCallCount)
        assertFalse("Quarantine must destroy key on intent deletion failure", fakeKeystore.hasKeyUnchecked())
        assertTrue(File(dir, AndroidKeystoreSessionStore.INTENT_MARKER_FILE_NAME).isFile)

        // Simulate restart: pending intent/cleanup blocks load without decrypt until completeCleanup.
        CanonicalScopeRegistry.clearInProcessQuarantine(dir)
        val restarted = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)
        assertEquals(SessionStoreResult.Success(true), restarted.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), restarted.load())
        assertEquals(decryptsBefore, fakeKeystore.decryptCallCount)

        assertEquals(SessionStoreResult.Success(Unit), restarted.completeCleanup())
        assertEquals(SessionStoreResult.Success(false), restarted.isCleanupPending())
        assertFalse(File(dir, AndroidKeystoreSessionStore.INTENT_MARKER_FILE_NAME).exists())
        assertFalse(File(dir, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME).exists())
    }

    @Test
    fun uncertainCommitMarkerAndDeleteFailStillDestroysKeyIndependently() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }
        assertTrue(fakeKeystore.hasKeyUnchecked())

        // Both quarantine marker-write AND session file deletion fail during uncertain commit,
        // yet independent Keystore key destruction MUST still run and succeed.
        faultOps.failPostRenameFsyncForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        faultOps.failQuarantineMarkerWrite = true
        faultOps.failQuarantineDelete = true
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN), store.saveAtomic(rec))
        }

        assertFalse("Independent key destruction must succeed even if marker+delete fail", fakeKeystore.hasKeyUnchecked())
        assertTrue("Session file remained due to injected delete failure", File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).isFile)
        assertFalse("Cleanup marker was not written due to injected marker failure", File(dir, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME).exists())

        // Even after simulated process death AND even if commit.intent were missing, load()
        // still fails closed with READ_FAILED because the key was destroyed and load() never creates keys.
        CanonicalScopeRegistry.clearInProcessQuarantine(dir)
        val restarted = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)
        // With commit.intent present, load returns Success(null) without decrypt.
        val decryptsBefore = fakeKeystore.decryptCallCount
        assertEquals(SessionStoreResult.Success(true), restarted.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), restarted.load())
        assertEquals(decryptsBefore, fakeKeystore.decryptCallCount)

        // Even if commit.intent were absent on disk after crash, destroyed key makes ciphertext undecryptable.
        assertTrue(File(dir, AndroidKeystoreSessionStore.INTENT_MARKER_FILE_NAME).delete())
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), restarted.load())
        assertFalse("load() must never recreate a destroyed key", fakeKeystore.hasKeyUnchecked())
    }

    @Test
    fun allThreeQuarantineStepsFailAndColdStartCleanupGateBlocksSignInUntilVerifiedCleanup() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        // All three quarantine steps fail: marker-write, file-delete, AND key-delete.
        faultOps.failPostRenameFsyncForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        faultOps.failQuarantineMarkerWrite = true
        faultOps.failQuarantineDelete = true
        fakeKeystore.failNextDelete = true
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN), store.saveAtomic(rec))
        }

        // In-process remains quarantined fail closed.
        assertEquals(SessionStoreResult.Success(true), store.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), store.load())
        assertTrue("Key remained because all three quarantine steps failed", fakeKeystore.hasKeyUnchecked())

        // Simulate process death -> first-APK ColdStartCleanupGate runs before allowing sign-in.
        faultOps.failQuarantineMarkerWrite = false
        faultOps.failQuarantineDelete = false
        CanonicalScopeRegistry.clearInProcessQuarantine(dir)
        val coldStartStore = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)
        val gate = ColdStartCleanupGate(coldStartStore)

        // While Keystore is still unavailable, cold-start cleanup fails closed and blocks sign-in.
        fakeKeystore.unavailable = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), gate.prepareForFreshSignIn())
        assertEquals(SessionStoreResult.Success(false), gate.isSignInAllowed())
        syntheticRecord(generation = 3L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), coldStartStore.saveAtomic(rec))
        }

        // Once Keystore recovers, retryCleanup completes durably, deletes key/files, and unlocks sign-in.
        fakeKeystore.unavailable = false
        assertEquals(SessionStoreResult.Success(Unit), gate.retryCleanup())
        assertEquals(SessionStoreResult.Success(true), gate.isSignInAllowed())
        assertFalse(fakeKeystore.hasKeyUnchecked())
        assertFalse(File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())
        assertFalse(File(dir, AndroidKeystoreSessionStore.INTENT_MARKER_FILE_NAME).exists())
        assertFalse(File(dir, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME).exists())

        syntheticRecord(generation = 3L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), coldStartStore.saveAtomic(rec))
        }
        coldStartStore.load().getOrNull()!!.use { rec ->
            assertEquals(3L, rec.generation)
        }
    }

    @Test
    fun staleFailureOrCleanupFromOldEpochNeverCorruptsNewEpoch() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        // Trigger an uncertain commit at the old epoch and capture its epoch.
        faultOps.failPostRenameFsyncForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN), store.saveAtomic(rec))
        }
        val staleEpoch = store.currentEpoch()

        // Recover cleanly and establish a new epoch with generation 99.
        assertEquals(SessionStoreResult.Success(Unit), store.completeCleanup())
        syntheticRecord(generation = 99L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }
        val activeEpoch = store.currentEpoch()
        assertTrue(activeEpoch > staleEpoch)

        // A delayed cleanup retry scoped to the stale epoch MUST be a safe no-op.
        assertEquals(SessionStoreResult.Success(false), store.completeCleanupIfEpoch(staleEpoch))
        assertEquals(SessionStoreResult.Success(false), store.isCleanupPending())
        assertTrue(fakeKeystore.hasKeyUnchecked())

        // A stale closed record save failure MUST NOT quarantine or disturb the active epoch.
        val closedRec = syntheticRecord(generation = 1L)
        closedRec.close()
        assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(closedRec))
        assertEquals(activeEpoch, store.currentEpoch())

        // Active epoch's generation 99 session remains intact and readable.
        store.load().getOrNull()!!.use { rec ->
            assertEquals(99L, rec.generation)
        }
    }

    @Test
    fun firstTimeCreatedParentDirectoriesAreDurablyFsynced() {
        val base = tempFolder.newFolder("durable-parents-root")
        val level1 = File(base, "level1")
        val level2 = File(level1, "level2")
        val scopeDir = File(level2, "scope")
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = scopeDir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        val expectedFsynced = listOf(
            base.canonicalFile.path,
            level1.canonicalFile.path,
            level2.canonicalFile.path,
            scopeDir.canonicalFile.path,
        )
        for (expectedPath in expectedFsynced) {
            assertTrue(
                "Expected newly created directory or ancestor to be fsynced: $expectedPath (actual: ${faultOps.fsyncedDirectories})",
                faultOps.fsyncedDirectories.contains(expectedPath),
            )
        }

        // Failure to fsync a newly created parent fails closed before writing any session file.
        val failBase = tempFolder.newFolder("durable-parents-fail")
        val failScope = File(File(failBase, "child1"), "scope")
        val failOps = FaultInjectingFileStorageOps()
        failOps.failNextFsyncForDirName = "child1"
        val failStore = newStore(dir = failScope, fakeKeystore = JvmFakeKeystoreAeadProvider(), fileOps = failOps)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), failStore.saveAtomic(rec))
        }
        assertFalse(File(failScope, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())
    }

    @Test
    fun cleanupMarkerCommitFailureFailsClosedPreAndPostRename() {
        // Case A: Pre-rename failure when persisting cleanup.pending -> fails closed in-process.
        val dirA = tempFolder.newFolder()
        val fakeA = JvmFakeKeystoreAeadProvider()
        val faultOpsA = FaultInjectingFileStorageOps()
        val storeA = newStore(dir = dirA, fakeKeystore = fakeA, fileOps = faultOpsA)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), storeA.saveAtomic(rec))
        }

        faultOpsA.failWriteBeforeRenameForFileName = AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), storeA.markCleanupPending())
        assertEquals(SessionStoreResult.Success(true), storeA.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), storeA.load())
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), storeA.saveAtomic(rec))
        }
        assertEquals(SessionStoreResult.Success(Unit), storeA.completeCleanup())
        assertEquals(SessionStoreResult.Success(false), storeA.isCleanupPending())
        assertFalse(fakeA.hasKey())

        // Case B: Post-rename directory fsync failure committing cleanup.pending -> durable across restart.
        val dirB = tempFolder.newFolder()
        val fakeB = JvmFakeKeystoreAeadProvider()
        val faultOpsB = FaultInjectingFileStorageOps()
        val storeB = newStore(dir = dirB, fakeKeystore = fakeB, fileOps = faultOpsB)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), storeB.saveAtomic(rec))
        }

        faultOpsB.failPostRenameFsyncForFileName = AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), storeB.markCleanupPending())
        assertTrue(File(dirB, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME).isFile)
        assertFalse(File(dirB, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())

        // Simulate process restart: durable cleanup.pending keeps store fail closed until completeCleanup.
        CanonicalScopeRegistry.clearInProcessQuarantine(dirB)
        val restartedB = newStore(dir = dirB, fakeKeystore = fakeB, fileOps = faultOpsB)
        assertEquals(SessionStoreResult.Success(true), restartedB.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), restartedB.load())
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), restartedB.saveAtomic(rec))
        }
        assertEquals(SessionStoreResult.Success(Unit), restartedB.completeCleanup())
        assertEquals(SessionStoreResult.Success(false), restartedB.isCleanupPending())
        assertFalse(fakeB.hasKey())
    }

    @Test
    fun coldStartCleanupGateStartsClosedEvenWithCiphertextWithoutMarkerAndSerializesRecovery() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        // Persist valid ciphertext with NO cleanup.pending and NO commit.intent.
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }
        assertEquals(SessionStoreResult.Success(false), store.isCleanupPending())
        assertTrue(File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).isFile)
        assertFalse(File(dir, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME).exists())

        // Fresh cold-start gate MUST start closed BEFORE prepareForFreshSignIn is ever called.
        CanonicalScopeRegistry.clearInProcessQuarantine(dir)
        val coldStartStore = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)
        val gate = ColdStartCleanupGate(coldStartStore)
        assertEquals(
            "Gate must start closed before prepareForFreshSignIn even with ciphertext and no marker",
            SessionStoreResult.Success(false),
            gate.isSignInAllowed(),
        )

        // Failed prepareForFreshSignIn keeps the gate closed.
        fakeKeystore.unavailable = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), gate.prepareForFreshSignIn())
        assertEquals(SessionStoreResult.Success(false), gate.isSignInAllowed())

        // Successful retryCleanup opens the gate after verified full cleanup.
        fakeKeystore.unavailable = false
        assertEquals(SessionStoreResult.Success(Unit), gate.retryCleanup())
        assertEquals(SessionStoreResult.Success(true), gate.isSignInAllowed())
        assertFalse(fakeKeystore.hasKeyUnchecked())
        assertFalse(File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())
        assertFalse(File(dir, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME).exists())

        // Calling retryCleanup directly without prepareForFreshSignIn (UI-order independent) also works.
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), coldStartStore.saveAtomic(rec))
        }
        val secondGate = ColdStartCleanupGate(coldStartStore)
        assertEquals(SessionStoreResult.Success(false), secondGate.isSignInAllowed())
        assertEquals(SessionStoreResult.Success(Unit), secondGate.retryCleanup())
        assertEquals(SessionStoreResult.Success(true), secondGate.isSignInAllowed())
        assertFalse(fakeKeystore.hasKeyUnchecked())
        assertFalse(File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())
    }

    @Test
    fun markCleanupPendingAndCompleteCleanupIndependentlyDestroyKeyOnMarkerOrDeleteFailure() {
        // Subcase A: markCleanupPending fails on pre-rename marker write AND best-effort delete fails ->
        // key MUST still be destroyed independently; fresh instance after process death fails closed.
        val dirA = tempFolder.newFolder()
        val fakeA = JvmFakeKeystoreAeadProvider()
        val opsA = FaultInjectingFileStorageOps()
        val storeA = newStore(dir = dirA, fakeKeystore = fakeA, fileOps = opsA)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), storeA.saveAtomic(rec))
        }
        opsA.failWriteBeforeRenameForFileName = AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME
        opsA.failQuarantineDelete = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), storeA.markCleanupPending())
        assertFalse("markCleanupPending failure must independently destroy Keystore key", fakeA.hasKeyUnchecked())

        CanonicalScopeRegistry.clearInProcessQuarantine(dirA)
        val restartedA = newStore(dir = dirA, fakeKeystore = fakeA, fileOps = opsA)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), restartedA.load())
        assertFalse("load() must never recreate a destroyed key", fakeA.hasKeyUnchecked())

        // Subcase B: markCleanupPending fails on post-rename marker fsync AND best-effort delete fails ->
        // key is independently destroyed AND cleanup.pending survives restart.
        val dirB = tempFolder.newFolder()
        val fakeB = JvmFakeKeystoreAeadProvider()
        val opsB = FaultInjectingFileStorageOps()
        val storeB = newStore(dir = dirB, fakeKeystore = fakeB, fileOps = opsB)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), storeB.saveAtomic(rec))
        }
        opsB.failPostRenameFsyncForFileName = AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME
        opsB.failQuarantineDelete = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), storeB.markCleanupPending())
        assertFalse("Post-rename markCleanupPending failure must independently destroy key", fakeB.hasKeyUnchecked())

        CanonicalScopeRegistry.clearInProcessQuarantine(dirB)
        val restartedB = newStore(dir = dirB, fakeKeystore = fakeB, fileOps = opsB)
        assertEquals(SessionStoreResult.Success(true), restartedB.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), restartedB.load())

        // Subcase C: completeCleanup fails on marker write AND ciphertext deletion -> key still destroyed.
        val dirC = tempFolder.newFolder()
        val fakeC = JvmFakeKeystoreAeadProvider()
        val opsC = FaultInjectingFileStorageOps()
        val storeC = newStore(dir = dirC, fakeKeystore = fakeC, fileOps = opsC)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), storeC.saveAtomic(rec))
        }
        opsC.failWriteBeforeRenameForFileName = AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME
        opsC.failQuarantineDelete = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), storeC.completeCleanup())
        assertFalse("completeCleanup marker failure must independently destroy key", fakeC.hasKeyUnchecked())

        CanonicalScopeRegistry.clearInProcessQuarantine(dirC)
        val restartedC = newStore(dir = dirC, fakeKeystore = fakeC, fileOps = opsC)
        assertEquals(SessionStoreResult.Failure(SessionStoreError.READ_FAILED), restartedC.load())
        assertFalse(fakeC.hasKeyUnchecked())

        // Subcase D: completeCleanup fails on ciphertext delete -> key still destroyed independently.
        val dirD = tempFolder.newFolder()
        val fakeD = JvmFakeKeystoreAeadProvider()
        val opsD = FaultInjectingFileStorageOps()
        val storeD = newStore(dir = dirD, fakeKeystore = fakeD, fileOps = opsD)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), storeD.saveAtomic(rec))
        }
        opsD.failDeleteForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        opsD.failQuarantineDelete = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), storeD.completeCleanup())
        assertFalse("completeCleanup delete failure must independently destroy key", fakeD.hasKeyUnchecked())

        // Subcase E: All persistent barriers fail (marker write + file delete + key delete) in completeCleanup ->
        // cold-start gate after simulated process death blocks sign-in until verified cleanup succeeds.
        val dirE = tempFolder.newFolder()
        val fakeE = JvmFakeKeystoreAeadProvider()
        val opsE = FaultInjectingFileStorageOps()
        val storeE = newStore(dir = dirE, fakeKeystore = fakeE, fileOps = opsE)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), storeE.saveAtomic(rec))
        }
        opsE.failWriteBeforeRenameForFileName = AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME
        opsE.failQuarantineDelete = true
        fakeE.failNextDelete = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), storeE.completeCleanup())
        assertTrue(fakeE.hasKeyUnchecked())

        opsE.failQuarantineDelete = false
        CanonicalScopeRegistry.clearInProcessQuarantine(dirE)
        val restartedE = newStore(dir = dirE, fakeKeystore = fakeE, fileOps = opsE)
        val gateE = ColdStartCleanupGate(restartedE)
        assertEquals(SessionStoreResult.Success(false), gateE.isSignInAllowed())
        assertEquals(SessionStoreResult.Success(Unit), gateE.prepareForFreshSignIn())
        assertEquals(SessionStoreResult.Success(true), gateE.isSignInAllowed())
        assertFalse(fakeE.hasKeyUnchecked())
        assertFalse(File(dirE, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())
    }

    @Test
    fun saveAtomicPostBlockProcessLockFailurePreservesCommitBoundary() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val faultOps = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = faultOps)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        // 1. Pre-block process lock open failure -> proven no-commit -> WRITE_FAILED, gen 1 intact.
        faultOps.failNextPreBlockProcessLockOpen = true
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(rec))
        }
        store.load().getOrNull()!!.use { rec ->
            assertEquals(1L, rec.generation)
        }

        // 2. Post-block process lock close failure AFTER durable replace + intent disarm ->
        // MUST NOT be misclassified as WRITE_FAILED; committed gen 2 is preserved.
        faultOps.failNextPostBlockProcessLockClose = true
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }
        assertEquals(SessionStoreResult.Success(false), store.isCleanupPending())
        store.load().getOrNull()!!.use { rec ->
            assertEquals(2L, rec.generation)
        }

        // 3. Post-block process lock close failure AFTER uncertain commit ->
        // MUST stay COMMIT_UNCERTAIN (never downgraded to WRITE_FAILED) and remain quarantined.
        faultOps.failPostRenameFsyncForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        faultOps.failNextPostBlockProcessLockClose = true
        syntheticRecord(generation = 3L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN), store.saveAtomic(rec))
        }
        assertEquals(SessionStoreResult.Success(true), store.isCleanupPending())
        assertFalse(fakeKeystore.hasKeyUnchecked())
    }

    @Test
    fun completeCleanupPreBlockLockFailureQuarantinesFailClosedWithoutUnlockedDestructiveOps() {
        val dir = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val ops = FaultInjectingFileStorageOps()
        val store = newStore(dir = dir, fakeKeystore = fakeKeystore, fileOps = ops)

        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store.saveAtomic(rec))
        }

        // Exact review reproducer: OS lock open fails + failNextDelete armed ->
        // completeCleanup must fail closed AND leave isCleanupPending() == true,
        // without running destructive key deletion outside the OS lock.
        val deleteCallsBefore = fakeKeystore.deleteKeyCallCount
        ops.failNextPreBlockProcessLockOpen = true
        fakeKeystore.failNextDelete = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), store.completeCleanup())
        assertEquals(
            "Pre-lock cleanup failure must not run destructive key delete without OS lock",
            deleteCallsBefore,
            fakeKeystore.deleteKeyCallCount,
        )
        assertEquals(SessionStoreResult.Success(true), store.isCleanupPending())
        assertEquals(SessionStoreResult.Success(null), store.load())
        syntheticRecord(generation = 2L).use { rec ->
            assertEquals(SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED), store.saveAtomic(rec))
        }

        // Next retry acquires OS lock, hits failNextDelete inside OS lock -> stays quarantined.
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), store.completeCleanup())
        assertEquals(SessionStoreResult.Success(true), store.isCleanupPending())

        // Final retry succeeds durably.
        assertEquals(SessionStoreResult.Success(Unit), store.completeCleanup())
        assertEquals(SessionStoreResult.Success(false), store.isCleanupPending())
        assertFalse(fakeKeystore.hasKeyUnchecked())
        assertFalse(File(dir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())
    }

    @Test
    fun cleanupPreAndPostLockFailuresAndStaleEpochBoundaries() {
        // 1. Inner catch before hasSession check (probe IO error inside OS lock) quarantines in-process.
        val dir1 = tempFolder.newFolder()
        val fake1 = JvmFakeKeystoreAeadProvider()
        val ops1 = FaultInjectingFileStorageOps()
        val store1 = newStore(dir = dir1, fakeKeystore = fake1, fileOps = ops1)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store1.saveAtomic(rec))
        }
        ops1.failProbeForFileName = AndroidKeystoreSessionStore.SESSION_FILE_NAME
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), store1.completeCleanup())
        ops1.failProbeForFileName = null
        assertEquals(SessionStoreResult.Success(true), store1.isCleanupPending())
        assertFalse("Inner failure under OS lock must still independently destroy key", fake1.hasKeyUnchecked())
        assertEquals(SessionStoreResult.Success(Unit), store1.completeCleanup())
        assertEquals(SessionStoreResult.Success(false), store1.isCleanupPending())

        // 2. markCleanupPending pre-block OS lock open failure quarantines without unlocked destructive ops,
        //    and post-block OS lock close failure after durable mark does not run extra destructive delete.
        val dir2 = tempFolder.newFolder()
        val fake2 = JvmFakeKeystoreAeadProvider()
        val ops2 = FaultInjectingFileStorageOps()
        val store2 = newStore(dir = dir2, fakeKeystore = fake2, fileOps = ops2)
        syntheticRecord(generation = 1L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store2.saveAtomic(rec))
        }
        ops2.failNextPreBlockProcessLockOpen = true
        assertEquals(SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED), store2.markCleanupPending())
        assertEquals(0, fake2.deleteKeyCallCount)
        assertEquals(SessionStoreResult.Success(true), store2.isCleanupPending())

        ops2.failNextPostBlockProcessLockClose = true
        assertEquals(SessionStoreResult.Success(Unit), store2.markCleanupPending())
        assertEquals("Confirmed markCleanupPending must not trigger destructive delete on lock close", 0, fake2.deleteKeyCallCount)

        // 3. completeCleanup post-block OS lock close failure after durable completion preserves Success,
        //    does not re-quarantine, and does not run a second destructive deleteKey.
        ops2.failNextPostBlockProcessLockClose = true
        assertEquals(SessionStoreResult.Success(Unit), store2.completeCleanup())
        assertEquals("Confirmed completeCleanup must not trigger a second deleteKey on lock close", 1, fake2.deleteKeyCallCount)
        assertEquals(SessionStoreResult.Success(false), store2.isCleanupPending())
        assertFalse(fake2.hasKeyUnchecked())

        // 4. Stale expectedEpoch is a pure no-op even when OS lock open would fail.
        val staleEpoch = store2.currentEpoch()
        syntheticRecord(generation = 10L).use { rec ->
            assertEquals(SessionStoreResult.Success(Unit), store2.saveAtomic(rec))
        }
        val activeDeletesBefore = fake2.deleteKeyCallCount
        ops2.failNextPreBlockProcessLockOpen = true
        assertEquals(SessionStoreResult.Success(false), store2.completeCleanupIfEpoch(staleEpoch))
        ops2.failNextPreBlockProcessLockOpen = false
        assertEquals(activeDeletesBefore, fake2.deleteKeyCallCount)
        assertEquals(SessionStoreResult.Success(false), store2.isCleanupPending())
        assertTrue(fake2.hasKeyUnchecked())
        store2.load().getOrNull()!!.use { rec ->
            assertEquals(10L, rec.generation)
        }
    }

    private fun awaitCanonicalLockContention(dir: File) {
        val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (CanonicalScopeRegistry.queueLengthFor(dir) == 0) {
            if (System.nanoTime() > deadlineNanos) {
                throw AssertionError("Timed out waiting for second store instance to block on canonical scope lock")
            }
            Thread.yield()
        }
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
