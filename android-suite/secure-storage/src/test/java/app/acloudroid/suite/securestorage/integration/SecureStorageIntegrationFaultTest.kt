package app.acloudroid.suite.securestorage.integration

import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.CanonicalScopeRegistry
import app.acloudroid.suite.securestorage.FaultInjectingFileStorageOps
import app.acloudroid.suite.securestorage.JvmFakeKeystoreAeadProvider
import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.SessionStoreResult
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Mandatory fault-injection & lifecycle integration tests covering:
 * 1. Account A logout -> Account B login -> late Account A write / read / stale cleanup.
 * 2. Overlapping cleanup / retry / sign-in serialization.
 * 3. Process-death recovery across active session, mid-logout, uncertain commit, and orphan temps.
 * 4. Uncertain commit (`COMMIT_UNCERTAIN`) and partial cleanup failures (`CLEANUP_PENDING`).
 * 5. Single-owner enforcement and no-restore policy.
 */
class SecureStorageIntegrationFaultTest {
    @get:Rule
    val tempFolder: TemporaryFolder = TemporaryFolder()

    private class TestHarness(
        val rootDir: File,
        val storeDir: File,
        val coordDir: File,
        val mediaDir: File,
        val fakeKeystore: JvmFakeKeystoreAeadProvider,
        val storeFileOps: FaultInjectingFileStorageOps,
        val coordFileOps: FaultInjectingFileStorageOps,
        val mediaFileOps: FaultInjectingMediaCacheFileOps,
        val store: AndroidKeystoreSessionStore,
        val adapter: KeystoreSessionAdapter,
        val oracle: SingleBindLivenessOracle,
        val mediaCache: GenerationScopedMediaCache,
        val coordinator: ColdStartSessionCoordinator,
    ) : AutoCloseable {
        override fun close() {
            coordinator.close()
        }
    }

    private fun createHarness(
        rootDir: File = tempFolder.newFolder(),
        fakeKeystore: JvmFakeKeystoreAeadProvider = JvmFakeKeystoreAeadProvider(),
        storeFileOps: FaultInjectingFileStorageOps = FaultInjectingFileStorageOps(),
        coordFileOps: FaultInjectingFileStorageOps = FaultInjectingFileStorageOps(),
        mediaFileOps: FaultInjectingMediaCacheFileOps = FaultInjectingMediaCacheFileOps(),
        extraCleaners: List<PrivateCacheNamespaceCleaner> = emptyList(),
        quota: MediaQuotaConfig = MediaQuotaConfig(),
    ): TestHarness {
        val storeDir = File(rootDir, "session_store")
        val coordDir = File(rootDir, "coordinator_state")
        val mediaDir = File(rootDir, "private_media_cache")
        val scope = "photos-test"

        val store = AndroidKeystoreSessionStore(
            storageDir = storeDir,
            scopeContext = AndroidKeystoreSessionStore.buildScopeContext(scope),
            cipherProvider = fakeKeystore,
            fileOps = storeFileOps,
            lockFile = File(rootDir, ".store.lock"),
        )
        val adapter = KeystoreSessionAdapter(store)
        val oracle = SingleBindLivenessOracle()
        val mediaCache = GenerationScopedMediaCache(
            namespaceId = "photos-media",
            cacheRootDir = mediaDir,
            livenessOracle = oracle,
            quota = quota,
            fileOps = mediaFileOps,
        )
        val coordinator = ColdStartSessionCoordinator.createSingleOwnerInternal(
            sessionBridge = adapter,
            cacheCleaners = listOf(mediaCache) + extraCleaners,
            stateDir = coordDir,
            lockFile = File(rootDir, ".coord.lock"),
            fileOps = coordFileOps,
            storeScope = scope,
        ).getOrNull() ?: error("Failed to claim single-owner coordinator")

        assertTrue(oracle.bind(coordinator))

        return TestHarness(
            rootDir = rootDir,
            storeDir = storeDir,
            coordDir = coordDir,
            mediaDir = mediaDir,
            fakeKeystore = fakeKeystore,
            storeFileOps = storeFileOps,
            coordFileOps = coordFileOps,
            mediaFileOps = mediaFileOps,
            store = store,
            adapter = adapter,
            oracle = oracle,
            mediaCache = mediaCache,
            coordinator = coordinator,
        )
    }

    private fun signInSynthetic(
        coordinator: ColdStartSessionCoordinator,
        dsid: String,
        generation: Long,
        cookie: String = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_ONLY_$generation\"",
    ): IntegrationResult<ActiveSessionToken> {
        val attemptId = coordinator.authorizeSignInAttempt().getOrNull() ?: SignInAttemptId(1L)
        return coordinator.commitSignIn(
            attemptId = attemptId,
            regionWireCode = SessionRegion.GLOBAL.wireCode,
            dsidUtf8 = dsid.toByteArray(Charsets.UTF_8),
            generation = generation,
            cookieHeaderUtf8 = cookie.toByteArray(Charsets.UTF_8),
            clientId = "550e8400-e29b-41d4-a716-446655440000",
        )
    }

    private fun syntheticPng(payloadSize: Int = 64): ByteArray {
        val out = ByteArray(payloadSize.coerceAtLeast(16))
        val header = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        System.arraycopy(header, 0, out, 0, header.size)
        for (i in header.size until out.size) {
            out[i] = (i and 0x7F).toByte()
        }
        return out
    }

    private fun syntheticJpeg(payloadSize: Int = 64): ByteArray {
        val out = ByteArray(payloadSize.coerceAtLeast(16))
        out[0] = 0xFF.toByte()
        out[1] = 0xD8.toByte()
        out[2] = 0xFF.toByte()
        out[3] = 0xE0.toByte()
        for (i in 4 until out.size) {
            out[i] = ((i * 7) and 0x7F).toByte()
        }
        return out
    }

    // -------------------------------------------------------------------------
    // Fault 1: Account A logout -> Account B login -> late Account A write/read/cleanup
    // -------------------------------------------------------------------------

    @Test
    fun accountALogoutThenAccountBLoginBlocksLateAccountAWriteReadAndStaleCleanup() {
        createHarness().use { h ->
            assertEquals(LifecycleGateState.CLOSED_COLD_START, h.coordinator.currentSnapshot().state)
            assertEquals(IntegrationResult.Success(false), h.coordinator.isSignInAllowed())

            // Cold-start cleanup opens gate.
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            assertEquals(IntegrationResult.Success(true), h.coordinator.isSignInAllowed())

            // Account A signs in (gen 1).
            val tokenA = signInSynthetic(h.coordinator, "100001-synth-a", 1L).getOrNull()
            assertNotNull(tokenA)
            tokenA!!

            val keyA1 = TrustedMediaAssetKey.create("asset-a-1", MediaVariantKind.THUMBNAIL)!!
            val keyA2 = TrustedMediaAssetKey.create("asset-a-2", MediaVariantKind.THUMBNAIL)!!
            val pngA = syntheticPng(96)

            // Account A publishes asset-a-1 and opens an in-flight sink for asset-a-2.
            val publishedA = h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenA.epoch,
                    generation = tokenA.generation,
                    assetKey = keyA1,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_PNG,
                    expectedLength = pngA.size.toLong(),
                ),
            ).getOrNull()!!.use { sink ->
                assertEquals(IntegrationResult.Success(Unit), sink.writeChunk(pngA))
                sink.commit().getOrNull()!!
            }

            val inFlightSinkA = h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenA.epoch,
                    generation = tokenA.generation,
                    assetKey = keyA2,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_PNG,
                ),
            ).getOrNull()!!
            assertEquals(IntegrationResult.Success(Unit), inFlightSinkA.writeChunk(pngA.copyOf(32)))

            // Account A logs out: session, key, and gen_1 cache namespace are wiped.
            val logoutA = h.coordinator.logout(expectedEpoch = tokenA.epoch)
            assertTrue(logoutA.isSuccess)
            assertEquals(IntegrationResult.Success(false), h.mediaCache.hasAnyArtifacts())
            assertFalse(h.fakeKeystore.hasKeyUnchecked())

            // Account B signs in (gen 2) and writes its own media in gen_2.
            val tokenB = signInSynthetic(h.coordinator, "200002-synth-b", 2L).getOrNull()
            assertNotNull(tokenB)
            tokenB!!
            assertNotEquals(tokenA.epoch, tokenB.epoch)

            val keyB = TrustedMediaAssetKey.create("asset-b-1", MediaVariantKind.THUMBNAIL)!!
            val jpegB = syntheticJpeg(128)
            val publishedB = h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenB.epoch,
                    generation = tokenB.generation,
                    assetKey = keyB,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_JPEG,
                    expectedLength = jpegB.size.toLong(),
                ),
            ).getOrNull()!!.use { sink ->
                assertEquals(IntegrationResult.Success(Unit), sink.writeChunk(jpegB))
                sink.commit().getOrNull()!!
            }

            // Late Account A operations MUST ALL fail closed without touching Account B!
            // 1) Late writeChunk on A's open sink
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                inFlightSinkA.writeChunk(pngA.copyOfRange(32, pngA.size)),
            )
            // 2) Late commit on A's sink
            assertTrue(inFlightSinkA.commit().isFailure)
            inFlightSinkA.close()

            // 3) Late openSink with A's epoch
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                h.mediaCache.openSink(
                    MediaWriteRequest(
                        epoch = tokenA.epoch,
                        generation = tokenA.generation,
                        assetKey = keyA1,
                        expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    ),
                ),
            )

            // 4) Late openSink with B's epoch but A's generation
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.GENERATION_MISMATCH),
                h.mediaCache.openSink(
                    MediaWriteRequest(
                        epoch = tokenB.epoch,
                        generation = tokenA.generation,
                        assetKey = keyA1,
                        expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    ),
                ),
            )

            // 5) Late presentation read of A's published entry (with either A's or B's epoch)
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                h.mediaCache.readVerifiedBytes(publishedA, tokenA.epoch, 1024),
            )
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                h.mediaCache.readVerifiedBytes(publishedA, tokenB.epoch, 1024),
            )

            // 6) Stale logout / retryCleanup scoped to A's epoch MUST NOT disturb B!
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                h.coordinator.logout(expectedEpoch = tokenA.epoch),
            )
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                h.coordinator.retryCleanup(expectedEpoch = tokenA.epoch),
            )
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                h.coordinator.retryCleanup(expectedEpoch = null),
            )

            // Account B's session, key, and gen_2 media remain completely intact and readable!
            assertEquals(LifecycleGateState.ACTIVE_SESSION, h.coordinator.currentSnapshot().state)
            assertEquals(tokenB.epoch, h.coordinator.currentSnapshot().epoch)
            assertTrue(h.fakeKeystore.hasKeyUnchecked())
            assertFalse(File(h.mediaDir, "gen_1").exists())
            val readB = h.mediaCache.readVerifiedBytes(publishedB, tokenB.epoch, 1024)
            assertTrue(readB.isSuccess)
            assertArrayEquals(jpegB, readB.getOrNull())
        }
    }

    @Test
    fun concurrentLateAccountACommitRacesAgainstLogoutAndAccountBLogin() {
        createHarness().use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val tokenA = signInSynthetic(h.coordinator, "100001-synth-a", 1L).getOrNull()!!
            val keyA = TrustedMediaAssetKey.create("race-asset-a", MediaVariantKind.THUMBNAIL)!!
            val pngA = syntheticPng(100)

            val sinkA = h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenA.epoch,
                    generation = tokenA.generation,
                    assetKey = keyA,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_PNG,
                    expectedLength = pngA.size.toLong(),
                ),
            ).getOrNull()!!
            assertEquals(IntegrationResult.Success(Unit), sinkA.writeChunk(pngA))

            val readyToCommit = CountDownLatch(1)
            val allowCommit = CountDownLatch(1)
            val commitResult = AtomicReference<IntegrationResult<PublishedMediaEntry>>()

            val executor = Executors.newSingleThreadExecutor()
            try {
                executor.submit {
                    readyToCommit.countDown()
                    allowCommit.await(5, TimeUnit.SECONDS)
                    commitResult.set(sinkA.commit())
                }

                assertTrue(readyToCommit.await(5, TimeUnit.SECONDS))
                // Logout A and login B while A's worker is poised right before commit().
                assertTrue(h.coordinator.logout(expectedEpoch = tokenA.epoch).isSuccess)
                val tokenB = signInSynthetic(h.coordinator, "200002-synth-b", 2L).getOrNull()!!

                allowCommit.countDown()
                executor.shutdown()
                assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))

                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                    commitResult.get(),
                )
                assertFalse("gen_1 must not be recreated by late A commit", File(h.mediaDir, "gen_1").exists())
                assertEquals(tokenB.generation, h.coordinator.currentSnapshot().activeGeneration)
            } finally {
                sinkA.close()
                executor.shutdownNow()
            }
        }
    }

    // -------------------------------------------------------------------------
    // Fault 2: Overlapping cleanup / retry serialization
    // -------------------------------------------------------------------------

    @Test
    fun overlappingCleanupAndRetryAreSerializedAndStaleRetryNeverWipesNewAccount() {
        createHarness().use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val tokenA = signInSynthetic(h.coordinator, "100001-synth-a", 1L).getOrNull()!!

            // Write an artifact in gen_1 and inject persistent cache delete failure during logout.
            val keyA = TrustedMediaAssetKey.create("overlap-a", MediaVariantKind.THUMBNAIL)!!
            val pngA = syntheticPng(80)
            h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenA.epoch,
                    generation = tokenA.generation,
                    assetKey = keyA,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_PNG,
                ),
            ).getOrNull()!!.use { sink ->
                assertTrue(sink.writeChunk(pngA).isSuccess)
                assertTrue(sink.commit().isSuccess)
            }

            h.mediaFileOps.failAllDeletes = true
            val logoutRes = h.coordinator.logout(expectedEpoch = tokenA.epoch)
            assertEquals(IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED), logoutRes)
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
            assertEquals(IntegrationResult.Success(false), h.coordinator.isSignInAllowed())

            // Sign-in is strictly blocked while CLEANUP_PENDING.
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_PENDING),
                signInSynthetic(h.coordinator, "200002-synth-b", 2L),
            )

            // Clear fault and launch 4 overlapping retryCleanup(failedEpoch) threads simultaneously.
            val failedEpoch = h.coordinator.currentSnapshot().epoch
            h.mediaFileOps.failAllDeletes = false

            val startBarrier = CountDownLatch(1)
            val successCount = AtomicInteger(0)
            val staleCount = AtomicInteger(0)
            val executor = Executors.newFixedThreadPool(4)
            try {
                val futures = (0 until 4).map {
                    executor.submit {
                        startBarrier.await(5, TimeUnit.SECONDS)
                        when (h.coordinator.retryCleanup(expectedEpoch = failedEpoch)) {
                            is IntegrationResult.Success -> successCount.incrementAndGet()
                            is IntegrationResult.Failure -> staleCount.incrementAndGet()
                        }
                    }
                }
                startBarrier.countDown()
                futures.forEach { it.get(5, TimeUnit.SECONDS) }
            } finally {
                executor.shutdownNow()
            }

            // Exactly ONE retry transitioned CLEANUP_PENDING -> READY_FOR_SIGN_IN; the other 3
            // saw STALE_EPOCH and returned as pure no-ops.
            assertEquals(1, successCount.get())
            assertEquals(3, staleCount.get())
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)
            assertEquals(IntegrationResult.Success(true), h.coordinator.isSignInAllowed())

            // Account B signs in cleanly.
            val tokenB = signInSynthetic(h.coordinator, "200002-synth-b", 2L).getOrNull()!!
            // Any late retry holding failedEpoch is rejected and leaves B intact.
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                h.coordinator.retryCleanup(expectedEpoch = failedEpoch),
            )
            assertEquals(LifecycleGateState.ACTIVE_SESSION, h.coordinator.currentSnapshot().state)
            assertEquals(tokenB.generation, h.coordinator.currentSnapshot().activeGeneration)
        }
    }

    // -------------------------------------------------------------------------
    // Fault 3: Process-death recovery (active session, mid-logout, uncertain commit, orphans)
    // -------------------------------------------------------------------------

    @Test
    fun processDeathDuringActiveSessionEnforcesNoRestoreAndFullCleanupBeforeSignIn() {
        val sharedRoot = tempFolder.newFolder()
        val persistentKeystore = JvmFakeKeystoreAeadProvider()

        // Process 1: sign in and populate private media cache, plus leave an orphan temp file.
        createHarness(rootDir = sharedRoot, fakeKeystore = persistentKeystore).use { p1 ->
            assertTrue(p1.coordinator.runColdStartCleanup().isSuccess)
            val tokenA = signInSynthetic(p1.coordinator, "100001-synth-a", 1L).getOrNull()!!
            val keyA = TrustedMediaAssetKey.create("crash-asset", MediaVariantKind.THUMBNAIL)!!
            val pngA = syntheticPng(72)
            p1.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenA.epoch,
                    generation = tokenA.generation,
                    assetKey = keyA,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_PNG,
                ),
            ).getOrNull()!!.use { sink ->
                assertTrue(sink.writeChunk(pngA).isSuccess)
                assertTrue(sink.commit().isSuccess)
            }
            // Leave an abandoned orphan temp file simulating sudden SIGKILL mid-download.
            File(File(p1.mediaDir, "gen_1"), ".tmp.orphan-sigkill.part").writeBytes(ByteArray(16))
        }
        // Clear in-process quarantine state to simulate brand-new OS process.
        CanonicalScopeRegistry.clearInProcessQuarantine(File(sharedRoot, "session_store"))

        // Process 2 (cold start after SIGKILL):
        createHarness(rootDir = sharedRoot, fakeKeystore = persistentKeystore).use { p2 ->
            // Gate MUST start closed; no restore is ever performed; decrypt is NEVER called.
            assertEquals(LifecycleGateState.CLOSED_COLD_START, p2.coordinator.currentSnapshot().state)
            assertEquals(IntegrationResult.Success(false), p2.coordinator.isSignInAllowed())
            assertEquals(SessionStoreResult.Success(null), p2.adapter.loadNoRestore())
            assertEquals(0, persistentKeystore.decryptCallCount)

            // Sign-in is blocked until cold-start cleanup confirms deletion of session, key, and caches.
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.GATE_CLOSED),
                signInSynthetic(p2.coordinator, "200002-synth-b", 2L),
            )

            assertTrue(p2.coordinator.runColdStartCleanup().isSuccess)
            assertFalse(persistentKeystore.hasKeyUnchecked())
            assertFalse(File(p2.storeDir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())
            assertEquals(IntegrationResult.Success(false), p2.mediaCache.hasAnyArtifacts())
            assertEquals(IntegrationResult.Success(true), p2.coordinator.isSignInAllowed())

            // Fresh sign-in now succeeds.
            assertTrue(signInSynthetic(p2.coordinator, "200002-synth-b", 2L).isSuccess)
        }
    }

    @Test
    fun processDeathMidLogoutRecoversThroughCleanupPendingRetry() {
        val sharedRoot = tempFolder.newFolder()
        val persistentKeystore = JvmFakeKeystoreAeadProvider()

        // Process 1: sign in, start logout, fail cache deletion mid-cleanup, then SIGKILL.
        createHarness(rootDir = sharedRoot, fakeKeystore = persistentKeystore).use { p1 ->
            assertTrue(p1.coordinator.runColdStartCleanup().isSuccess)
            val tokenA = signInSynthetic(p1.coordinator, "100001-synth-a", 1L).getOrNull()!!
            val keyA = TrustedMediaAssetKey.create("mid-logout", MediaVariantKind.THUMBNAIL)!!
            p1.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenA.epoch,
                    generation = tokenA.generation,
                    assetKey = keyA,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_PNG,
                ),
            ).getOrNull()!!.use { sink ->
                assertTrue(sink.writeChunk(syntheticPng(64)).isSuccess)
                assertTrue(sink.commit().isSuccess)
            }

            p1.mediaFileOps.failAllDeletes = true
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED),
                p1.coordinator.logout(expectedEpoch = tokenA.epoch),
            )
            // Coordinator cleanup marker MUST be durably persisted on disk before crash.
            assertTrue(
                File(p1.coordDir, ColdStartSessionCoordinator.COORDINATOR_CLEANUP_MARKER_NAME).isFile,
            )
        }
        CanonicalScopeRegistry.clearInProcessQuarantine(File(sharedRoot, "session_store"))

        // Process 2: recovers from durable cleanup marker via retryCleanup().
        createHarness(rootDir = sharedRoot, fakeKeystore = persistentKeystore).use { p2 ->
            assertEquals(IntegrationResult.Success(false), p2.coordinator.isSignInAllowed())
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.GATE_CLOSED),
                signInSynthetic(p2.coordinator, "200002-synth-b", 2L),
            )

            assertTrue(p2.coordinator.retryCleanup().isSuccess)
            assertFalse(
                File(p2.coordDir, ColdStartSessionCoordinator.COORDINATOR_CLEANUP_MARKER_NAME).exists(),
            )
            assertFalse(persistentKeystore.hasKeyUnchecked())
            assertEquals(IntegrationResult.Success(false), p2.mediaCache.hasAnyArtifacts())
            assertEquals(IntegrationResult.Success(true), p2.coordinator.isSignInAllowed())
        }
    }

    // -------------------------------------------------------------------------
    // Fault 4: Uncertain commit & partial cleanup failures
    // -------------------------------------------------------------------------

    @Test
    fun uncertainSessionCommitEntersCleanupPendingAndBlocksSignInUntilRetrySucceeds() {
        createHarness().use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)

            // Inject post-rename directory fsync failure -> COMMIT_UNCERTAIN.
            h.storeFileOps.failPostRenameFsyncForFileName =
                AndroidKeystoreSessionStore.SESSION_FILE_NAME
            val commitRes = signInSynthetic(h.coordinator, "100001-synth-a", 1L)
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN),
                commitRes,
            )

            // Coordinator MUST be in CLEANUP_PENDING with gate closed and key independently destroyed.
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
            assertEquals(IntegrationResult.Success(false), h.coordinator.isSignInAllowed())
            assertFalse(h.fakeKeystore.hasKeyUnchecked())

            // New sign-in blocked until retryCleanup() confirms full durable cleanup.
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_PENDING),
                signInSynthetic(h.coordinator, "200002-synth-b", 2L),
            )

            assertTrue(h.coordinator.retryCleanup().isSuccess)
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)
            assertEquals(IntegrationResult.Success(true), h.coordinator.isSignInAllowed())
            assertTrue(signInSynthetic(h.coordinator, "200002-synth-b", 2L).isSuccess)
        }
    }

    @Test
    fun provenPreReplaceWriteFailureLeavesGateReadyForSignIn() {
        createHarness().use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)

            // Inject pre-replace staging write failure -> WRITE_FAILED (proven no-commit).
            h.storeFileOps.failNextStagingWrite = true
            val commitRes = signInSynthetic(h.coordinator, "100001-synth-a", 1L)
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.SESSION_WRITE_FAILED),
                commitRes,
            )

            // Gate remains READY_FOR_SIGN_IN without entering CLEANUP_PENDING.
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)
            assertTrue(signInSynthetic(h.coordinator, "100001-synth-a", 1L).isSuccess)
        }
    }

    @Test
    fun gateStaysClosedUntilAllPrivateCacheNamespacesAndKeystoreKeyAreConfirmedDeleted() {
        val secondaryFailDelete = AtomicBoolean(true)
        val secondaryHasArtifacts = AtomicBoolean(true)
        val secondaryCleaner = object : PrivateCacheNamespaceCleaner {
            override val namespaceId: String = "secondary-thumb-cache"

            override fun deleteAllNamespacesDurable(): IntegrationResult<Unit> {
                return if (secondaryFailDelete.get()) {
                    IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
                } else {
                    secondaryHasArtifacts.set(false)
                    IntegrationResult.Success(Unit)
                }
            }

            override fun hasAnyArtifacts(): IntegrationResult<Boolean> =
                IntegrationResult.Success(secondaryHasArtifacts.get())
        }

        createHarness(extraCleaners = listOf(secondaryCleaner)).use { h ->
            // Secondary namespace fails -> gate stays CLOSED in CLEANUP_PENDING.
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED),
                h.coordinator.runColdStartCleanup(),
            )
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
            assertEquals(IntegrationResult.Success(false), h.coordinator.isSignInAllowed())

            // Fix secondary namespace, but fail Keystore key deletion -> gate STILL CLOSED.
            secondaryFailDelete.set(false)
            h.fakeKeystore.failNextDelete = true
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED),
                h.coordinator.retryCleanup(),
            )
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
            assertEquals(IntegrationResult.Success(false), h.coordinator.isSignInAllowed())

            // Both secondary namespace and Keystore key succeed -> gate opens.
            assertTrue(h.coordinator.retryCleanup().isSuccess)
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)
            assertEquals(IntegrationResult.Success(true), h.coordinator.isSignInAllowed())
        }
    }

    // -------------------------------------------------------------------------
    // Single-owner conflict enforcement
    // -------------------------------------------------------------------------

    @Test
    fun competingCoordinatorOverSameScopeIsRejectedWithOwnerConflict() {
        val sharedRoot = tempFolder.newFolder()
        createHarness(rootDir = sharedRoot).use { h ->
            val duplicate = ColdStartSessionCoordinator.createSingleOwnerInternal(
                sessionBridge = h.adapter,
                cacheCleaners = listOf(h.mediaCache),
                stateDir = h.coordDir,
                lockFile = File(sharedRoot, ".coord.lock"),
                storeScope = "photos-test",
            )
            assertEquals(IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT), duplicate)
            assertNull(duplicate.getOrNull())
        }
    }
}
