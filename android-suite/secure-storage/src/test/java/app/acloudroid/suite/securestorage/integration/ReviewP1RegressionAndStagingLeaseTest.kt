package app.acloudroid.suite.securestorage.integration

import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.CanonicalScopeRegistry
import app.acloudroid.suite.securestorage.FaultInjectingFileStorageOps
import app.acloudroid.suite.securestorage.JvmFakeKeystoreAeadProvider
import app.acloudroid.suite.securestorage.SessionRegion
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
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
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Deterministic regression tests for all 3 P1 findings and additional conditions from PR #9 review:
 * - P1 #1: Active-session cookie refresh / authenticated-request persistence without UI epoch change,
 *   authoritative binding mismatch rejection, proven WRITE_FAILED preservation, COMMIT_UNCERTAIN
 *   quarantine, logout/revocation ordering, exercised directly and via JNI callback.
 * - P1 #2: Close A -> Reopen B with same generation + asset: non-reusable OwnerIncarnation,
 *   authority revocation & drain before ownership transfer, old owner blocked from reading,
 *   writing, aborting, or unscoped deleting B's files.
 * - P1 #3: Stale sink reservation isolation (limit 100, A reserves 60 -> logout -> B reserves 70 ->
 *   A.abort()/close() -> B second sink 70 -> QUOTA_EXCEEDED), old descriptor closing, staged+committed budget.
 * - Additional: TrustedMediaStagingLease for Rust StagedFile (no raw paths from UI/JNI, quota,
 *   Rust publish-permit, 64-byte header validation without buffering originals), lock-free
 *   readVerifiedChunks consumer (no cacheLock->lifecycleLock inversion) & pre-delivery magic validation.
 */
class ReviewP1RegressionAndStagingLeaseTest {
    @get:Rule
    val tempFolder: TemporaryFolder = TemporaryFolder()

    private class Harness(
        val rootDir: File,
        val storeDir: File,
        val coordDir: File,
        val mediaDir: File,
        val fakeKeystore: JvmFakeKeystoreAeadProvider,
        val storeFileOps: FaultInjectingFileStorageOps,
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
        scope: String = "p1-review",
        fakeKeystore: JvmFakeKeystoreAeadProvider = JvmFakeKeystoreAeadProvider(),
        storeFileOps: FaultInjectingFileStorageOps = FaultInjectingFileStorageOps(),
        mediaFileOps: FaultInjectingMediaCacheFileOps = FaultInjectingMediaCacheFileOps(),
        quota: MediaQuotaConfig = MediaQuotaConfig(),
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
            storeScope = scope,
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
            mediaFileOps = mediaFileOps,
            store = store,
            adapter = adapter,
            mediaCache = mediaCache,
            coordinator = coordinator,
            nativeCallback = nativeCallback,
        )
    }

    private fun pngBytes(size: Int = 64, fillByte: Byte = 0x11): ByteArray {
        val out = ByteArray(size.coerceAtLeast(16)) { fillByte }
        val hdr = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        System.arraycopy(hdr, 0, out, 0, hdr.size)
        return out
    }

    private fun jpegBytes(size: Int = 64, fillByte: Byte = 0x22): ByteArray {
        val out = ByteArray(size.coerceAtLeast(16)) { fillByte }
        out[0] = 0xFF.toByte()
        out[1] = 0xD8.toByte()
        out[2] = 0xFF.toByte()
        out[3] = 0xE0.toByte()
        return out
    }

    // =========================================================================
    // P1 #1: Active-session cookie refresh & authenticated-request persistence
    // =========================================================================

    @Test
    fun p1_1_activeSessionCookieRefreshViaJniPreservesUiEpochAndRejectsBindingMismatch() {
        openHarness().use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())
            val attemptId = h.coordinator.authorizeSignInAttempt().getOrNull()!!

            val dsid = "100001-synth"
            val clientId = "client-active-01"
            val cookieV1 = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_V1\""
            val cookieV2 = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_V2\""
            val cookieV3 = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_V3\""

            // 1) Initial sign-in commit via attempt-bound JNI callback.
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(
                    attemptId = attemptId,
                    regionCode = SessionRegion.GLOBAL.wireCode.toInt(),
                    generation = 5L,
                    dsid = dsid.toByteArray(),
                    cookieHeader = cookieV1.toByteArray(),
                    clientId = clientId.toByteArray(),
                ),
            )
            val initialSnap = h.coordinator.currentSnapshot()
            assertEquals(LifecycleGateState.ACTIVE_SESSION, initialSnap.state)
            assertEquals(AccountGeneration(5L), initialSnap.activeGeneration)

            // 2) Cookie refresh on active session via JNI callback -> OK, UI epoch UNCHANGED!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomic(
                    regionCode = SessionRegion.GLOBAL.wireCode.toInt(),
                    generation = 5L,
                    dsid = dsid.toByteArray(),
                    cookieHeader = cookieV2.toByteArray(),
                    clientId = clientId.toByteArray(),
                ),
            )
            assertEquals(initialSnap.epoch, h.coordinator.currentSnapshot().epoch)
            assertEquals(LifecycleGateState.ACTIVE_SESSION, h.coordinator.currentSnapshot().state)
            h.store.load().getOrNull()!!.use { rec ->
                assertTrue(rec.cookieHeader.contentEqualsConstantTime(cookieV2.toByteArray()))
            }

            // 3) Binding mismatches (same generation=5 is NOT enough!):
            // 3a) Different DSID
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(
                    regionCode = SessionRegion.GLOBAL.wireCode.toInt(),
                    generation = 5L,
                    dsid = "999999-other".toByteArray(),
                    cookieHeader = cookieV3.toByteArray(),
                    clientId = clientId.toByteArray(),
                ),
            )
            // 3b) Different Region
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(
                    regionCode = SessionRegion.MAINLAND_CHINA.wireCode.toInt(),
                    generation = 5L,
                    dsid = dsid.toByteArray(),
                    cookieHeader = cookieV3.toByteArray(),
                    clientId = clientId.toByteArray(),
                ),
            )
            // 3c) Different clientId
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(
                    regionCode = SessionRegion.GLOBAL.wireCode.toInt(),
                    generation = 5L,
                    dsid = dsid.toByteArray(),
                    cookieHeader = cookieV3.toByteArray(),
                    clientId = "client-other-02".toByteArray(),
                ),
            )
            // 3d) Different generation
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(
                    regionCode = SessionRegion.GLOBAL.wireCode.toInt(),
                    generation = 6L,
                    dsid = dsid.toByteArray(),
                    cookieHeader = cookieV3.toByteArray(),
                    clientId = clientId.toByteArray(),
                ),
            )

            // Prior committed cookieV2 and active session/epoch MUST remain intact!
            assertEquals(initialSnap.epoch, h.coordinator.currentSnapshot().epoch)
            assertEquals(LifecycleGateState.ACTIVE_SESSION, h.coordinator.currentSnapshot().state)
            h.store.load().getOrNull()!!.use { rec ->
                assertTrue(rec.cookieHeader.contentEqualsConstantTime(cookieV2.toByteArray()))
            }

            // 4) Proven WRITE_FAILED during active refresh preserves cookieV2 & active session!
            h.storeFileOps.failNextStagingWrite = true
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(
                    regionCode = SessionRegion.GLOBAL.wireCode.toInt(),
                    generation = 5L,
                    dsid = dsid.toByteArray(),
                    cookieHeader = cookieV3.toByteArray(),
                    clientId = clientId.toByteArray(),
                ),
            )
            assertEquals(initialSnap.epoch, h.coordinator.currentSnapshot().epoch)
            assertEquals(LifecycleGateState.ACTIVE_SESSION, h.coordinator.currentSnapshot().state)
            h.store.load().getOrNull()!!.use { rec ->
                assertTrue(rec.cookieHeader.contentEqualsConstantTime(cookieV2.toByteArray()))
            }

            // 5) Subsequent authenticated-request persistence succeeds with cookieV3, same UI epoch.
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomic(
                    regionCode = SessionRegion.GLOBAL.wireCode.toInt(),
                    generation = 5L,
                    dsid = dsid.toByteArray(),
                    cookieHeader = cookieV3.toByteArray(),
                    clientId = clientId.toByteArray(),
                ),
            )
            assertEquals(initialSnap.epoch, h.coordinator.currentSnapshot().epoch)
            h.store.load().getOrNull()!!.use { rec ->
                assertTrue(rec.cookieHeader.contentEqualsConstantTime(cookieV3.toByteArray()))
            }
        }
    }

    @Test
    fun p1_1_activeSessionUncertainCommitAndLogoutOrderingForbidRetainingActiveSession() {
        openHarness().use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())
            val attempt1 = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val dsid = "100001-synth"
            val clientId = "client-active-01"
            val cookieV1 = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_V1\""
            val cookieV2 = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_V2\""

            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(attempt1, 1, 1L, dsid.toByteArray(), cookieV1.toByteArray(), clientId.toByteArray()),
            )
            val epochBefore = h.coordinator.currentSnapshot().epoch

            // Inject post-rename fsync failure during active cookie refresh -> COMMIT_UNCERTAIN + CLEANUP_PENDING!
            h.storeFileOps.failPostRenameFsyncForFileName =
                AndroidKeystoreSessionStore.SESSION_FILE_NAME
            assertEquals(
                NativeCallbackStatus.COMMIT_UNCERTAIN,
                h.nativeCallback.saveAtomic(1, 1L, dsid.toByteArray(), cookieV2.toByteArray(), clientId.toByteArray()),
            )
            assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
            assertNotEquals(epochBefore, h.coordinator.currentSnapshot().epoch)
            assertFalse(h.fakeKeystore.hasKeyUnchecked())

            // Active update is now rejected because session was invalidated.
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(1, 1L, dsid.toByteArray(), cookieV2.toByteArray(), clientId.toByteArray()),
            )

            // Retry cleanup -> fresh sign-in -> logout -> late active update rejected.
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())
            val attempt2 = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(attempt2, 1, 2L, dsid.toByteArray(), cookieV1.toByteArray(), clientId.toByteArray()),
            )
            val activeEpoch = h.coordinator.currentSnapshot().epoch
            assertTrue(h.coordinator.logout(expectedEpoch = activeEpoch).isSuccess)
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                h.coordinator.updateActiveSession(
                    regionWireCode = 1,
                    dsidUtf8 = dsid.toByteArray(),
                    generation = 2L,
                    cookieHeaderUtf8 = cookieV2.toByteArray(),
                    clientId = clientId,
                    expectedEpoch = activeEpoch,
                ),
            )
        }
    }

    // =========================================================================
    // P1 #2: Close A -> Reopen B (same generation + asset) owner incarnation isolation
    // =========================================================================

    @Test
    fun p1_2_closedOwnerCannotReadWriteAbortOrUnscopedDeleteNewOwnerFilesWithSameGenAndAsset() {
        val sharedRoot = tempFolder.newFolder()
        val keystore = JvmFakeKeystoreAeadProvider()
        val scope = "reopen-same-gen"
        val sharedAsset = TrustedMediaAssetKey.create("shared-asset-01", MediaVariantKind.THUMBNAIL)!!
        val bytesA = pngBytes(64, fillByte = 0x33)
        val bytesB = pngBytes(64, fillByte = 0x77)

        // Owner A opens, signs in with gen 1, publishes sharedAsset, and keeps an open sinkA.
        val hA = openHarness(rootDir = sharedRoot, scope = scope, fakeKeystore = keystore)
        assertTrue(hA.coordinator.runColdStartCleanup().isSuccess)
        val attemptA = hA.coordinator.authorizeSignInAttempt().getOrNull()!!
        val tokenA = hA.coordinator.commitSignIn(
            attemptId = attemptA,
            regionWireCode = 1,
            dsidUtf8 = "100001-synth-a".toByteArray(),
            generation = 1L,
            cookieHeaderUtf8 = "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(),
            clientId = "client-a",
        ).getOrNull()!!

        val entryA = hA.mediaCache.openSink(
            MediaWriteRequest(
                epoch = tokenA.epoch,
                generation = AccountGeneration(1L),
                assetKey = sharedAsset,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                declaredContentType = MediaContentType.IMAGE_PNG,
            ),
        ).getOrNull()!!.use { sink ->
            assertTrue(sink.writeChunk(bytesA).isSuccess)
            sink.commit().getOrNull()!!
        }

        val staleSinkA = hA.mediaCache.openSink(
            MediaWriteRequest(
                epoch = tokenA.epoch,
                generation = AccountGeneration(1L),
                assetKey = TrustedMediaAssetKey.create("in-flight-a", MediaVariantKind.THUMBNAIL)!!,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
            ),
        ).getOrNull()!!
        assertTrue(staleSinkA.writeChunk(bytesA.copyOf(32)).isSuccess)

        // Close Owner A: revokes authority and drains BEFORE releasing scope slot.
        hA.close()
        CanonicalScopeRegistry.clearInProcessQuarantine(File(sharedRoot, "store"))

        // Owner B claims the EXACT SAME scope, cleans cold-start, signs in with SAME gen 1 & SAME asset!
        openHarness(rootDir = sharedRoot, scope = scope, fakeKeystore = keystore).use { hB ->
            assertNotEquals(hA.coordinator.ownerIncarnation, hB.coordinator.ownerIncarnation)
            assertTrue(hB.coordinator.runColdStartCleanup().isSuccess)
            val attemptB = hB.coordinator.authorizeSignInAttempt().getOrNull()!!
            val tokenB = hB.coordinator.commitSignIn(
                attemptId = attemptB,
                regionWireCode = 1,
                dsidUtf8 = "200002-synth-b".toByteArray(),
                generation = 1L,
                cookieHeaderUtf8 = "X-APPLE-WEBAUTH-TOKEN=\"B\"".toByteArray(),
                clientId = "client-b",
            ).getOrNull()!!

            val entryB = hB.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenB.epoch,
                    generation = AccountGeneration(1L),
                    assetKey = sharedAsset,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_PNG,
                ),
            ).getOrNull()!!.use { sink ->
                assertTrue(sink.writeChunk(bytesB).isSuccess)
                sink.commit().getOrNull()!!
            }

            // Old Owner A MUST NEVER read, write, abort, or delete Owner B's files!
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT),
                hA.mediaCache.readVerifiedBytes(entryA, tokenA.epoch, 1024),
            )
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT),
                hA.mediaCache.readVerifiedBytes(entryB, tokenB.epoch, 1024),
            )
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT),
                hA.mediaCache.openSink(
                    MediaWriteRequest(
                        epoch = tokenB.epoch,
                        generation = AccountGeneration(1L),
                        assetKey = sharedAsset,
                        expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    ),
                ),
            )
            // Entry from A rejected by B even if caller passes B's epoch!
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                hB.mediaCache.readVerifiedBytes(entryA, tokenB.epoch, 1024),
            )

            // Late sinkA write/commit/abort must fail closed and never touch B.
            assertTrue(staleSinkA.writeChunk(bytesA.copyOfRange(32, 64)).isFailure)
            assertTrue(staleSinkA.commit().isFailure)
            staleSinkA.abort()
            staleSinkA.close()

            // Unscoped deleteAllNamespacesDurable() on old cacheA MUST FAIL with OWNER_CONFLICT!
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT),
                hA.mediaCache.deleteAllNamespacesDurable(),
            )
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT),
                hA.coordinator.logout(),
            )

            // Owner B's file in gen_1 is 100% intact and readable!
            val readB = hB.mediaCache.readVerifiedBytes(entryB, tokenB.epoch, 1024)
            assertTrue(readB.isSuccess)
            assertArrayEquals(bytesB, readB.getOrNull())
        }
    }

    // =========================================================================
    // P1 #3: Stale sink abort/close MUST NOT release B's quota reservation
    // =========================================================================

    @Test
    fun p1_3_staleSinkAbortDoesNotReleaseNewSessionQuotaReservation() {
        val strictQuota = MediaQuotaConfig(
            maxChunkBytes = 100,
            maxThumbnailBytes = 100,
            maxFullMediaBytes = 100,
            maxGenerationTotalBytes = 100,
            maxGenerationFileCount = 10,
            maxTotalCacheBytes = 100,
        )
        openHarness(quota = strictQuota).use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)

            // Account A (gen 1) reserves 60 bytes.
            val attemptA = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val tokenA = h.coordinator.commitSignIn(
                attemptA, 1, "100001-a".toByteArray(), 1L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
            ).getOrNull()!!
            val sinkA = h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenA.epoch,
                    generation = AccountGeneration(1L),
                    assetKey = TrustedMediaAssetKey.create("a-item", MediaVariantKind.THUMBNAIL)!!,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                ),
            ).getOrNull()!!
            assertEquals(IntegrationResult.Success(Unit), sinkA.writeChunk(pngBytes(60)))
            assertEquals(60L, h.mediaCache.totalActiveReservedBytesForTest())

            // Logout A: closes sinkA's channel and clears A's reservation.
            assertTrue(h.coordinator.logout(expectedEpoch = tokenA.epoch).isSuccess)
            assertEquals(0L, h.mediaCache.totalActiveReservedBytesForTest())

            // Account B (gen 2) opens sinkB1 and reserves 70 bytes.
            val attemptB = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val tokenB = h.coordinator.commitSignIn(
                attemptB, 1, "200002-b".toByteArray(), 2L, "X-APPLE-WEBAUTH-TOKEN=\"B\"".toByteArray(), "client-b",
            ).getOrNull()!!
            val sinkB1 = h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = tokenB.epoch,
                    generation = AccountGeneration(2L),
                    assetKey = TrustedMediaAssetKey.create("b-item-1", MediaVariantKind.THUMBNAIL)!!,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                ),
            ).getOrNull()!!
            try {
                assertEquals(IntegrationResult.Success(Unit), sinkB1.writeChunk(pngBytes(70)))
                assertEquals(70L, h.mediaCache.totalActiveReservedBytesForTest())

                // Late A.abort() and A.close() MUST NOT subtract 60 from B's 70!
                sinkA.abort()
                sinkA.close()
                assertEquals(70L, h.mediaCache.totalActiveReservedBytesForTest())

                // B opens second sinkB2 and tries to write 70 bytes -> MUST fail with QUOTA_EXCEEDED!
                h.mediaCache.openSink(
                    MediaWriteRequest(
                        epoch = tokenB.epoch,
                        generation = AccountGeneration(2L),
                        assetKey = TrustedMediaAssetKey.create("b-item-2", MediaVariantKind.THUMBNAIL)!!,
                        expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    ),
                ).getOrNull()!!.use { sinkB2 ->
                    assertEquals(
                        IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                        sinkB2.writeChunk(pngBytes(70)),
                    )
                }

                // B's first sinkB1 reservation is still intact and commits cleanly.
                assertEquals(70L, h.mediaCache.totalActiveReservedBytesForTest())
                val committedB1 = sinkB1.commit()
                assertTrue(committedB1.isSuccess)
                assertEquals(0L, h.mediaCache.totalActiveReservedBytesForTest())
            } finally {
                sinkB1.close()
            }
        }
    }

    // =========================================================================
    // Additional #1: TrustedMediaStagingLease for Rust StagedFile
    // =========================================================================

    @Test
    fun trustedStagingLeaseEnforcesGenerationPathsQuotaRustPermitAndHeaderValidation() {
        val quota = MediaQuotaConfig(
            maxChunkBytes = 128,
            maxThumbnailBytes = 100,
            maxFullMediaBytes = 100,
            maxGenerationTotalBytes = 100,
            maxGenerationFileCount = 4,
            maxTotalCacheBytes = 100,
        )
        openHarness(quota = quota).use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val token = h.coordinator.commitSignIn(
                attempt, 1, "100001-a".toByteArray(), 3L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
            ).getOrNull()!!
            val key = TrustedMediaAssetKey.create("rust-staged-01", MediaVariantKind.THUMBNAIL)!!
            val payload = jpegBytes(80)

            // Acquire trusted staging lease (no raw paths from UI/JNI caller).
            val lease1 = h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = key,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_JPEG,
                    expectedLength = 80L,
                ),
            ).getOrNull()!!

            try {
                // Paths are strictly internal and confined inside mediaDir/gen_3/.
                val trustedPaths = h.mediaCache.trustedPathsFor(lease1)!!
                val expectedGenDir = File(h.mediaDir, "gen_3").toPath()
                assertEquals(expectedGenDir, trustedPaths.tempPath.parent)
                assertEquals(expectedGenDir, trustedPaths.finalPath.parent)
                assertEquals(80L, h.mediaCache.totalActiveReservedBytesForTest())

                // Second concurrent lease for 50 bytes exceeds total 100 -> QUOTA_EXCEEDED.
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                    h.mediaCache.acquireStagingLease(
                        MediaStagingLeaseRequest(
                            epoch = token.epoch,
                            generation = token.generation,
                            assetKey = TrustedMediaAssetKey.create("rust-staged-02", MediaVariantKind.THUMBNAIL)!!,
                            expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                            expectedLength = 50L,
                        ),
                    ),
                )

                // Phase 1: Rust writes tempPath, Kotlin validates & releases all Kotlin locks.
                Files.write(trustedPaths.tempPath, payload)
                val prepared = lease1.prepareForRustPublish()
                assertTrue(prepared.isSuccess)

                // Phase 2: Rust executes atomic rename strictly under Rust PublishPermit (zero Kotlin locks held!).
                Files.move(
                    trustedPaths.tempPath,
                    trustedPaths.finalPath,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )

                // Phase 3: Kotlin confirms post-rename durability (fsync + regular file + size + magic).
                val published = lease1.confirmRustPublished(prepared.getOrNull()!!)
                assertTrue(published.isSuccess)
                assertEquals(0L, h.mediaCache.totalActiveReservedBytesForTest())

                val read = h.mediaCache.readVerifiedBytes(published.getOrNull()!!, token.epoch, 1024)
                assertArrayEquals(payload, read.getOrNull())
            } finally {
                lease1.close()
            }

            // Invalid magic staged by Rust (HTML error page) is rejected before publish and temp deleted!
            val badKey = TrustedMediaAssetKey.create("rust-staged-bad", MediaVariantKind.THUMBNAIL)!!
            h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = badKey,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 20L,
                ),
            ).getOrNull()!!.use { badLease ->
                val badPaths = h.mediaCache.trustedPathsFor(badLease)!!
                Files.write(badPaths.tempPath, "<html>Error!</html>!".toByteArray())
                val res = badLease.prepareForRustPublish()
                assertEquals(IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED), res)
                assertFalse(Files.exists(badPaths.tempPath))
            }
            assertEquals(0L, h.mediaCache.totalActiveReservedBytesForTest())
        }
    }

    // =========================================================================
    // Additional #2: readVerifiedChunks lock-free consumer & pre-delivery magic validation
    // =========================================================================

    @Test
    fun readVerifiedChunksDoesNotHoldCacheLockDuringConsumerAndValidatesSignatureBeforeDelivery() {
        openHarness().use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val token = h.coordinator.commitSignIn(
                attempt, 1, "100001-a".toByteArray(), 1L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
            ).getOrNull()!!
            val key = TrustedMediaAssetKey.create("stream-asset", MediaVariantKind.THUMBNAIL)!!
            val payload = pngBytes(256)

            val entry = h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = key,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    declaredContentType = MediaContentType.IMAGE_PNG,
                ),
            ).getOrNull()!!.use { sink ->
                assertTrue(sink.writeChunk(payload).isSuccess)
                sink.commit().getOrNull()!!
            }

            // 1) Invalid signature on disk (same 256-byte size, corrupted header): consumer receives ZERO bytes!
            val committedFile = File(File(h.mediaDir, "gen_1"), key.safeStorageFileName)
            committedFile.setWritable(true, true)
            val tampered = ByteArray(256) { 'X'.code.toByte() }
            "<!DOCTYPE html>".toByteArray().copyInto(tampered)
            committedFile.writeBytes(tampered)

            val consumerCallsOnTampered = AtomicInteger(0)
            val tamperedRes = h.mediaCache.readVerifiedChunks(
                entry = entry,
                expectedEpoch = token.epoch,
                chunkSize = 32,
            ) { _, _ ->
                consumerCallsOnTampered.incrementAndGet()
            }
            assertEquals(IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED), tamperedRes)
            assertEquals(0, consumerCallsOnTampered.get())

            // Restore valid bytes and verify concurrent logout inside consumer causes ZERO deadlock!
            committedFile.writeBytes(payload)
            val executor = Executors.newSingleThreadExecutor()
            try {
                val logoutDone = CountDownLatch(1)
                val logoutResult = AtomicReference<IntegrationResult<LifecycleEpoch>>()
                val chunksSeen = AtomicInteger(0)

                val readResult = h.mediaCache.readVerifiedChunks(
                    entry = entry,
                    expectedEpoch = token.epoch,
                    chunkSize = 32,
                ) { _, _ ->
                    if (chunksSeen.incrementAndGet() == 1) {
                        // Trigger coordinator.logout() (acquires lifecycleLock -> scopeLock -> cacheLock)
                        // on another thread and WAIT for it while inside consumer!
                        // If readVerifiedChunks held cacheLock or scopeLock, this would DEADLOCK!
                        executor.submit {
                            logoutResult.set(h.coordinator.logout(expectedEpoch = token.epoch))
                            logoutDone.countDown()
                        }
                        assertTrue(
                            "Deadlock detected: logout did not complete while consumer was running",
                            logoutDone.await(5, TimeUnit.SECONDS),
                        )
                    }
                }

                assertTrue(logoutResult.get()!!.isSuccess)
                assertEquals(IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH), readResult)
                assertEquals(1, chunksSeen.get())
            } finally {
                executor.shutdownNow()
            }
        }
    }

    @Test
    fun preparedTokenAndPathsAreNotTransferableAcrossIndependentCacheInstances() {
        openHarness(scope = "stage3-drive-left").use { left ->
            openHarness(scope = "stage3-drive-right").use { right ->
                fun lease(h: Harness): TrustedMediaStagingLease {
                    assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
                    val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
                    val active = h.coordinator.commitSignIn(
                        attempt, 1, "100001-synth".toByteArray(), 3L,
                        "SYNTH_COOKIE=fixture".toByteArray(), "client-stage3",
                    ).getOrNull()!!
                    return h.mediaCache.acquireStagingLease(MediaStagingLeaseRequest(
                        epoch = active.epoch,
                        generation = active.generation,
                        assetKey = TrustedMediaAssetKey.create("fixture-asset", MediaVariantKind.THUMBNAIL)!!,
                        expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                        expectedLength = 80L,
                    )).getOrNull()!!
                }
                lease(left).use { a ->
                    lease(right).use { b ->
                        // Both caches allocate local scalar id=1 and process the same bytes.
                        // Neither allows obtaining another instance's trusted paths.
                        assertEquals(null, left.mediaCache.trustedPathsFor(b))
                        assertEquals(null, right.mediaCache.trustedPathsFor(a))
                        val ap = left.mediaCache.trustedPathsFor(a)!!
                        val bp = right.mediaCache.trustedPathsFor(b)!!
                        val bytes = jpegBytes(80)
                        Files.write(ap.tempPath, bytes)
                        Files.write(bp.tempPath, bytes)
                        val proofA = a.prepareForRustPublish().getOrNull()!!
                        val proofB = b.prepareForRustPublish().getOrNull()!!
                        assertEquals(proofA.leaseId, proofB.leaseId)
                        assertEquals(null, right.mediaCache.trustedPathsFor(b))
                        Files.move(bp.tempPath, bp.finalPath, StandardCopyOption.ATOMIC_MOVE)
                        assertEquals(IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT), b.confirmRustPublished(proofA))
                        assertTrue(b.confirmRustPublished(proofB).isSuccess)
                        assertEquals(IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT), b.confirmRustPublished(proofB))
                        Files.move(ap.tempPath, ap.finalPath, StandardCopyOption.ATOMIC_MOVE)
                        a.abort()
                        assertFalse(Files.exists(ap.finalPath))
                        assertEquals(0L, left.mediaCache.totalActiveReservedBytesForTest())
                    }
                }
            }
        }
    }

    @Test
    fun scopedCallbackRejectsWrongRegionAndLegacySaveBeforeMutation() {
        openHarness().use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val scoped = RegionBoundStore(SessionRegion.GLOBAL, h.nativeCallback)
            fun fresh() = arrayOf("1234".toByteArray(), "fixture=value".toByteArray(), "fixture-id".toByteArray())
            val wrong = fresh()
            assertEquals(NativeCallbackStatus.WRITE_FAILED, scoped.saveAtomicForAttempt(
                attempt.value, SessionRegion.MAINLAND_CHINA.wireCode.toInt(), 3L, wrong[0], wrong[1], wrong[2]))
            assertTrue(wrong.all { data -> data.all { it == 0.toByte() } })
            val legacy = fresh()
            assertEquals(NativeCallbackStatus.WRITE_FAILED, scoped.saveAtomic(
                SessionRegion.GLOBAL.wireCode.toInt(), 3L, legacy[0], legacy[1], legacy[2]))
            assertTrue(legacy.all { data -> data.all { it == 0.toByte() } })
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)
            val allowed = fresh()
            assertEquals(NativeCallbackStatus.OK, scoped.saveAtomicForAttempt(
                attempt.value, SessionRegion.GLOBAL.wireCode.toInt(), 3L, allowed[0], allowed[1], allowed[2]))
            assertTrue(allowed.all { data -> data.all { it == 0.toByte() } })
            assertTrue(h.coordinator.logout() is IntegrationResult.Success)
        }
    }

    @Test
    fun scopedLoadRejectsReservedMalformedAndClosedGateFramesWithoutReturningBytes() {
        openHarness().use { h ->
            var gate = false
            val rogue = byteArrayOf(NativeCallbackStatus.LOAD_TAG_RECORD, 1, 2, 3)
            var calls = 0
            val wrapper = RegionBoundStore(SessionRegion.GLOBAL, object : SessionStoreNativeCallback by h.nativeCallback {
                override fun load(): ByteArray { calls += 1; return rogue }
            }) { gate }
            assertArrayEquals(byteArrayOf(NativeCallbackStatus.LOAD_TAG_READ_FAILED), wrapper.load())
            assertEquals(0,calls)
            gate = true
            assertArrayEquals(byteArrayOf(NativeCallbackStatus.LOAD_TAG_READ_FAILED), wrapper.load())
            assertEquals(1,calls)
            assertTrue(rogue.all { it == 0.toByte() })
            assertArrayEquals(byteArrayOf(NativeCallbackStatus.LOAD_TAG_READ_FAILED), wrapper.load())
        }
    }
}
