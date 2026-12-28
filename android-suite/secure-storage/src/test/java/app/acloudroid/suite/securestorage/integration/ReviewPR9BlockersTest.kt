package app.acloudroid.suite.securestorage.integration

import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.FaultInjectingFileStorageOps
import app.acloudroid.suite.securestorage.JvmFakeKeystoreAeadProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Targeted regression tests for the remaining PR #9 blockers (`PR #9#issuecomment-8154303675`):
 * - Active-session invalidation by pending coordinator marker, pending store marker, or marker
 *   read failure -> COMMIT_UNCERTAIN (never WRITE_FAILED) + CLEANUP_PENDING.
 * - Callback-level logout regression: late native refresh after logout CANNOT become a new sign-in.
 * - acquireStagingLease full physical+reserved quota (60 committed/untracked + 70 lease at cap 100),
 *   native stream exceeding reservation, zero-byte lease/FD cap, post-rename durability quarantine.
 * - OS process lock acquisition failure -> in-memory invalidation ONLY (zero un-locked destructive ops).
 * - Non-blocking close() + gated ownership handoff while active reader or native writer is running,
 *   plus final presentation check after last consumer callback.
 */
class ReviewPR9BlockersTest {
    @get:Rule
    val tempFolder: TemporaryFolder = TemporaryFolder()

    private class Harness(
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
        val mediaCache: GenerationScopedMediaCache,
        val coordinator: ColdStartSessionCoordinator,
        val nativeCallback: KeystoreNativeCallbackAdapter,
    ) : AutoCloseable {
        override fun close() {
            coordinator.close()
        }
    }

    private fun openHarness(
        rootDir: File = tempFolder.newFolder(),
        scope: String = "pr9-blockers",
        fakeKeystore: JvmFakeKeystoreAeadProvider = JvmFakeKeystoreAeadProvider(),
        storeFileOps: FaultInjectingFileStorageOps = FaultInjectingFileStorageOps(),
        coordFileOps: FaultInjectingFileStorageOps = FaultInjectingFileStorageOps(),
        mediaFileOps: FaultInjectingMediaCacheFileOps = FaultInjectingMediaCacheFileOps(),
        quota: MediaQuotaConfig = MediaQuotaConfig(),
        closeDrainTimeoutMillis: Long = 2_000L,
    ): Harness {
        val storeDir = File(rootDir, "store")
        val coordDir = File(rootDir, "coord")
        val mediaDir = File(rootDir, "media")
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
            namespaceId = "media-$scope",
            cacheRootDir = mediaDir,
            livenessOracle = oracle,
            quota = quota,
            fileOps = mediaFileOps,
        )
        val coordinator = ColdStartSessionCoordinator.createSingleOwnerInternal(
            sessionBridge = adapter,
            cacheCleaners = listOf(mediaCache),
            stateDir = coordDir,
            lockFile = File(rootDir, ".coord.lock"),
            fileOps = coordFileOps,
            storeScope = scope,
            closeDrainTimeoutMillis = closeDrainTimeoutMillis,
        ).getOrNull() ?: error("Failed to claim coordinator")
        assertTrue(oracle.bind(coordinator))
        val nativeCallback = KeystoreNativeCallbackAdapter(coordinator, adapter)
        return Harness(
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
            mediaCache = mediaCache,
            coordinator = coordinator,
            nativeCallback = nativeCallback,
        )
    }

    private fun pngBytes(size: Int = 64): ByteArray {
        val out = ByteArray(size.coerceAtLeast(16)) { 0x44 }
        val hdr = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        System.arraycopy(hdr, 0, out, 0, hdr.size)
        return out
    }

    // =========================================================================
    // Blocker 1: Pending marker / marker read error -> COMMIT_UNCERTAIN (not WRITE_FAILED)
    // =========================================================================

    @Test
    fun activeSessionInvalidatedByCoordinatorMarkerStoreMarkerOrProbeErrorReturnsCommitUncertain() {
        val dsid = "100001-synth"
        val clientId = "client-active-01"
        val cookieV1 = "X-APPLE-WEBAUTH-TOKEN=\"V1\""
        val cookieV2 = "X-APPLE-WEBAUTH-TOKEN=\"V2\""

        // Case A: Pending coordinator marker appears while session is active -> COMMIT_UNCERTAIN.
        openHarness(scope = "blk1-coord-marker").use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(attempt, 1, 1L, dsid.toByteArray(), cookieV1.toByteArray(), clientId.toByteArray()),
            )
            h.coordDir.mkdirs()
            File(h.coordDir, ColdStartSessionCoordinator.COORDINATOR_CLEANUP_MARKER_NAME)
                .writeText("PENDING")

            assertEquals(
                NativeCallbackStatus.COMMIT_UNCERTAIN,
                h.nativeCallback.saveAtomic(1, 1L, dsid.toByteArray(), cookieV2.toByteArray(), clientId.toByteArray()),
            )
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
        }

        // Case B: Pending store marker (cleanup.pending) appears while session is active -> COMMIT_UNCERTAIN.
        openHarness(scope = "blk1-store-marker").use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(attempt, 1, 1L, dsid.toByteArray(), cookieV1.toByteArray(), clientId.toByteArray()),
            )
            File(h.storeDir, AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME)
                .writeText("PENDING")

            assertEquals(
                NativeCallbackStatus.COMMIT_UNCERTAIN,
                h.nativeCallback.saveAtomic(1, 1L, dsid.toByteArray(), cookieV2.toByteArray(), clientId.toByteArray()),
            )
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
        }

        // Case C: Coordinator marker probe I/O error while session is active -> COMMIT_UNCERTAIN.
        openHarness(scope = "blk1-coord-probe-err").use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(attempt, 1, 1L, dsid.toByteArray(), cookieV1.toByteArray(), clientId.toByteArray()),
            )
            h.coordFileOps.failProbeForFileName =
                ColdStartSessionCoordinator.COORDINATOR_CLEANUP_MARKER_NAME

            assertEquals(
                NativeCallbackStatus.COMMIT_UNCERTAIN,
                h.nativeCallback.saveAtomic(1, 1L, dsid.toByteArray(), cookieV2.toByteArray(), clientId.toByteArray()),
            )
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
        }

        // Case D: Store marker probe I/O error while session is active -> COMMIT_UNCERTAIN.
        openHarness(scope = "blk1-store-probe-err").use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(attempt, 1, 1L, dsid.toByteArray(), cookieV1.toByteArray(), clientId.toByteArray()),
            )
            h.storeFileOps.failProbeForFileName =
                AndroidKeystoreSessionStore.CLEANUP_MARKER_FILE_NAME

            assertEquals(
                NativeCallbackStatus.COMMIT_UNCERTAIN,
                h.nativeCallback.saveAtomic(1, 1L, dsid.toByteArray(), cookieV2.toByteArray(), clientId.toByteArray()),
            )
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
        }
    }

    @Test
    fun lateNativeRefreshAfterLogoutCannotBecomeNewSignInWithoutAuthorizedAttempt() {
        openHarness(scope = "blk1-logout-regression").use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())
            val dsid = "100001-synth"
            val clientId = "client-a"
            val cookieV1 = "X-APPLE-WEBAUTH-TOKEN=\"V1\""
            val cookieV2 = "X-APPLE-WEBAUTH-TOKEN=\"V2\""

            // 1) Authorized sign-in succeeds and consumes attempt token.
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(attempt, 1, 1L, dsid.toByteArray(), cookieV1.toByteArray(), clientId.toByteArray()),
            )

            // 2) Active cookie refresh succeeds without a new sign-in attempt.
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomic(1, 1L, dsid.toByteArray(), cookieV2.toByteArray(), clientId.toByteArray()),
            )

            // 3) Logout transitions to READY_FOR_SIGN_IN with NO armed sign-in attempt.
            assertTrue(h.coordinator.logout().isSuccess)
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)

            // 4) Late native refresh callback arrives -> MUST be rejected (WRITE_FAILED) and NOT sign in!
            val lateDsid = dsid.toByteArray()
            val lateCookie = cookieV2.toByteArray()
            val lateClient = clientId.toByteArray()
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(1, 1L, lateDsid, lateCookie, lateClient),
            )
            assertTrue(lateDsid.all { it == 0.toByte() })
            assertTrue(lateCookie.all { it == 0.toByte() })
            assertTrue(lateClient.all { it == 0.toByte() })
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)
            assertFalse(File(h.storeDir, AndroidKeystoreSessionStore.SESSION_FILE_NAME).exists())
        }
    }

    // =========================================================================
    // Blocker 2: acquireStagingLease full quota, FD cap, stream cap, post-rename quarantine
    // =========================================================================

    @Test
    fun acquireStagingLeaseAccountsForCommittedOrphanFailedDeleteAndEnforcesFdAndStreamCaps() {
        val strictQuota = MediaQuotaConfig(
            maxChunkBytes = 100,
            maxThumbnailBytes = 100,
            maxFullMediaBytes = 100,
            maxGenerationTotalBytes = 100,
            maxGenerationFileCount = 4,
            maxTotalCacheBytes = 100,
            maxConcurrentActiveSinks = 2,
        )
        openHarness(scope = "blk2-quota", quota = strictQuota).use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val token = h.coordinator.commitSignIn(
                attempt, 1, "100001-a".toByteArray(), 1L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
            ).getOrNull()!!

            // Commit a 60-byte file in gen_1.
            val key1 = TrustedMediaAssetKey.create("committed-60", MediaVariantKind.THUMBNAIL)!!
            h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = key1,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                ),
            ).getOrNull()!!.use { sink ->
                assertTrue(sink.writeChunk(pngBytes(60)).isSuccess)
                assertTrue(sink.commit().isSuccess)
            }

            // 1) If eviction of the 60-byte committed file fails -> 60 + 70 > 100 => QUOTA_EXCEEDED!
            h.mediaFileOps.failNextDelete = true
            val key2 = TrustedMediaAssetKey.create("lease-70", MediaVariantKind.THUMBNAIL)!!
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                h.mediaCache.acquireStagingLease(
                    MediaStagingLeaseRequest(
                        epoch = token.epoch,
                        generation = token.generation,
                        assetKey = key2,
                        expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                        expectedLength = 70L,
                    ),
                ),
            )

            // 2) If an untracked 60-byte orphan .part sits on disk -> 60 orphan + 70 lease > 100 => QUOTA_EXCEEDED!
            val orphan = File(File(h.mediaDir, "gen_1"), ".tmp.untracked-orphan.part")
            orphan.writeBytes(ByteArray(60))
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                h.mediaCache.acquireStagingLease(
                    MediaStagingLeaseRequest(
                        epoch = token.epoch,
                        generation = token.generation,
                        assetKey = key2,
                        expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                        expectedLength = 70L,
                    ),
                ),
            )
            orphan.delete()

            // 3) When committed 60-byte file IS evictable -> evicted BEFORE granting 70-byte lease!
            val lease70 = h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = key2,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 70L,
                ),
            ).getOrNull()!!
            try {
                assertEquals(0, h.mediaCache.committedFileCountForGeneration(token.generation))
                assertEquals(70L, h.mediaCache.totalActiveReservedBytesForTest())

                // 4) Native stream writes 80 bytes (> 70 reserved) -> prepareForRustPublish rejects QUOTA_EXCEEDED!
                val paths70 = h.mediaCache.trustedPathsFor(lease70)!!
                Files.write(paths70.tempPath, pngBytes(80))
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                    lease70.prepareForRustPublish(),
                )
                assertFalse(Files.exists(paths70.tempPath))
            } finally {
                lease70.close()
            }

            // 5) Hard cap on concurrent active leases/sinks (maxConcurrentActiveSinks = 2):
            val l1 = h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = TrustedMediaAssetKey.create("fd-1", MediaVariantKind.THUMBNAIL)!!,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 20L,
                ),
            ).getOrNull()!!
            val l2 = h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = TrustedMediaAssetKey.create("fd-2", MediaVariantKind.THUMBNAIL)!!,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 20L,
                ),
            ).getOrNull()!!
            try {
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                    h.mediaCache.acquireStagingLease(
                        MediaStagingLeaseRequest(
                            epoch = token.epoch,
                            generation = token.generation,
                            assetKey = TrustedMediaAssetKey.create("fd-3", MediaVariantKind.THUMBNAIL)!!,
                            expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                            expectedLength = 20L,
                        ),
                    ),
                )
            } finally {
                l1.close()
                l2.close()
            }
        }
    }

    @Test
    fun failedPostRenameDurabilityQuarantinesAndDeletesUnverifiedArtifact() {
        openHarness(scope = "blk2-post-rename").use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val token = h.coordinator.commitSignIn(
                attempt, 1, "100001-a".toByteArray(), 1L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
            ).getOrNull()!!
            val key = TrustedMediaAssetKey.create("post-rename-fail", MediaVariantKind.THUMBNAIL)!!

            h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = key,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 64L,
                ),
            ).getOrNull()!!.use { lease ->
                val paths = h.mediaCache.trustedPathsFor(lease)!!
                Files.write(paths.tempPath, pngBytes(64))
                val prepared = lease.prepareForRustPublish().getOrNull()!!

                // Rust executes rename under PublishPermit.
                Files.move(
                    paths.tempPath,
                    paths.finalPath,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
                assertTrue(Files.exists(paths.finalPath))

                // Inject post-rename directory fsync failure during confirmRustPublished ->
                // MUST return IO_FAILED AND delete/quarantine unverified targetFile!
                h.mediaFileOps.failNextFsync = true
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED),
                    lease.confirmRustPublished(prepared),
                )
                assertFalse(
                    "Unverified artifact MUST be deleted on post-rename durability failure",
                    Files.exists(paths.finalPath),
                )
                assertEquals(0L, h.mediaCache.totalActiveReservedBytesForTest())
            }
        }
    }

    // =========================================================================
    // Blocker 3: Process lock failure (no un-locked disk ops) & non-blocking close/handoff
    // =========================================================================

    @Test
    fun processLockAcquisitionFailurePerformsOnlyInMemoryInvalidationWithoutUnlockedDiskOps() {
        openHarness(scope = "blk3-lock-fail").use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val token = h.coordinator.commitSignIn(
                attempt, 1, "100001-a".toByteArray(), 1L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
            ).getOrNull()!!

            // Populate a media file in gen_1 so we can prove cache deletion does NOT run outside OS lock!
            val key = TrustedMediaAssetKey.create("lock-fail-asset", MediaVariantKind.THUMBNAIL)!!
            h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = key,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                ),
            ).getOrNull()!!.use { sink ->
                assertTrue(sink.writeChunk(pngBytes(64)).isSuccess)
                assertTrue(sink.commit().isSuccess)
            }
            val deletesBefore = h.mediaFileOps.deleteCount.get()

            // Inject OS process lock open failure on updateActiveSession ->
            // MUST invalidate in-memory to CLEANUP_PENDING without writing marker or deleting cache!
            h.coordFileOps.failNextPreBlockProcessLockOpen = true
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.SESSION_COMMIT_UNCERTAIN),
                h.coordinator.updateActiveSession(
                    regionWireCode = 1,
                    dsidUtf8 = "100001-a".toByteArray(),
                    generation = 1L,
                    cookieHeaderUtf8 = "X-APPLE-WEBAUTH-TOKEN=\"A2\"".toByteArray(),
                    clientId = "client-a",
                ),
            )
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
            assertFalse(
                "Must NOT write coordinator marker outside OS process lock",
                File(h.coordDir, ColdStartSessionCoordinator.COORDINATOR_CLEANUP_MARKER_NAME).exists(),
            )
            assertEquals(
                "Must NOT delete cache files outside OS process lock",
                deletesBefore,
                h.mediaFileOps.deleteCount.get(),
            )
        }
    }

    @Test
    fun closeInvalidatesNonBlockingWithoutDeadlockAndGatesHandoffUntilActiveReaderAndWriterExit() {
        val sharedRoot = tempFolder.newFolder()
        val keystore = JvmFakeKeystoreAeadProvider()
        val scope = "blk3-close-handoff"

        val hA = openHarness(
            rootDir = sharedRoot,
            scope = scope,
            fakeKeystore = keystore,
            closeDrainTimeoutMillis = 50L,
        )
        assertTrue(hA.coordinator.runColdStartCleanup().isSuccess)
        val attemptA = hA.coordinator.authorizeSignInAttempt().getOrNull()!!
        val tokenA = hA.coordinator.commitSignIn(
            attemptA, 1, "100001-a".toByteArray(), 1L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
        ).getOrNull()!!

        val key = TrustedMediaAssetKey.create("drain-asset", MediaVariantKind.THUMBNAIL)!!
        val entry = hA.mediaCache.openSink(
            MediaWriteRequest(
                epoch = tokenA.epoch,
                generation = tokenA.generation,
                assetKey = key,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
            ),
        ).getOrNull()!!.use { sink ->
            assertTrue(sink.writeChunk(pngBytes(128)).isSuccess)
            sink.commit().getOrNull()!!
        }

        // Also hold an active native staging lease!
        val activeNativeLease = hA.mediaCache.acquireStagingLease(
            MediaStagingLeaseRequest(
                epoch = tokenA.epoch,
                generation = tokenA.generation,
                assetKey = TrustedMediaAssetKey.create("native-writer", MediaVariantKind.THUMBNAIL)!!,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                expectedLength = 64L,
            ),
        ).getOrNull()!!

        val inConsumer = CountDownLatch(1)
        val releaseConsumer = CountDownLatch(1)
        val reentrantLogoutRes = AtomicReference<IntegrationResult<LifecycleEpoch>>()
        val readRes = AtomicReference<IntegrationResult<Long>>()

        val executor = Executors.newSingleThreadExecutor()
        try {
            executor.submit {
                val r = hA.mediaCache.readVerifiedChunks(
                    entry = entry,
                    expectedEpoch = tokenA.epoch,
                    chunkSize = 128,
                ) { _, _ ->
                    inConsumer.countDown()
                    releaseConsumer.await(5, TimeUnit.SECONDS)
                    // Re-enter coordinator from inside consumer callback after close() started!
                    reentrantLogoutRes.set(hA.coordinator.logout())
                }
                readRes.set(r)
            }

            assertTrue(inConsumer.await(5, TimeUnit.SECONDS))

            // Close A while BOTH reader consumer AND activeNativeLease are still active!
            // Must NOT deadlock (close drains outside lifecycleLock).
            hA.coordinator.close()
            assertTrue("Native writer must be signalled cancelled on close", activeNativeLease.isCancelled())

            // Handoff MUST be gated (OWNER_CONFLICT) while reader/native writer are still active!
            val blockedB = ColdStartSessionCoordinator.createSingleOwnerInternal(
                sessionBridge = hA.adapter,
                cacheCleaners = emptyList(),
                stateDir = hA.coordDir,
                lockFile = File(sharedRoot, ".coord.lock"),
                storeScope = scope,
            )
            assertEquals(IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT), blockedB)

            // Release consumer -> reader exits, reentrant logout got OWNER_CONFLICT,
            // AND final presentation check after last consumer callback returns OWNER_CONFLICT!
            releaseConsumer.countDown()
            executor.shutdown()
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))
            assertEquals(IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT), reentrantLogoutRes.get())
            assertEquals(IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT), readRes.get())

            // Still blocked because activeNativeLease has not exited yet!
            val stillBlockedB = ColdStartSessionCoordinator.createSingleOwnerInternal(
                sessionBridge = hA.adapter,
                cacheCleaners = emptyList(),
                stateDir = hA.coordDir,
                lockFile = File(sharedRoot, ".coord.lock"),
                storeScope = scope,
            )
            assertEquals(IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT), stillBlockedB)

            // Abort/close activeNativeLease -> last active writer exits -> deferred handoff releases slot!
            activeNativeLease.close()

            val hB = openHarness(rootDir = sharedRoot, scope = scope, fakeKeystore = keystore)
            hB.use {
                assertTrue(hB.coordinator.runColdStartCleanup().isSuccess)
            }
        } finally {
            releaseConsumer.countDown()
            activeNativeLease.close()
            executor.shutdownNow()
        }
    }
}
