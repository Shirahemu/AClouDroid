package app.acloudroid.suite.securestorage.integration

import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.FaultInjectingFileStorageOps
import app.acloudroid.suite.securestorage.JvmFakeKeystoreAeadProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Targeted regression tests for PR #9 round-2 review findings (`PR #9#issuecomment-8154726432`):
 * 1. Stale Account A callback cannot hijack Account B's newly authorized sign-in attempt;
 *    concurrent/superseded/cancelled 2FA attempts & explicit active-refresh separation.
 * 2. Same-key replacement physical quota (60 committed K + 70 lease/chunk K at cap 100 -> QUOTA_EXCEEDED)
 *    and fail-closed directory enumeration failure.
 * 3. Lease-bound rename & SHA-256 identity proof in confirmRustPublished: rejects no-rename,
 *    cross-lease token, double-confirm, and content substitution while preserving prior publication.
 * 4. Normal logout drains activeNativeWriterCount before declaring READY_FOR_SIGN_IN.
 */
class ReviewPR9Round2Test {
    @get:Rule
    val tempFolder: TemporaryFolder = TemporaryFolder()

    private class Harness(
        val mediaDir: File,
        val store: AndroidKeystoreSessionStore,
        val mediaFileOps: FaultInjectingMediaCacheFileOps,
        val mediaCache: GenerationScopedMediaCache,
        val coordinator: ColdStartSessionCoordinator,
        val nativeCallback: KeystoreNativeCallbackAdapter,
    ) : AutoCloseable {
        override fun close() {
            coordinator.close()
        }
    }

    private fun openHarness(
        scope: String,
        quota: MediaQuotaConfig = MediaQuotaConfig(),
        closeDrainTimeoutMillis: Long = 2_000L,
        rootDir: File = tempFolder.newFolder(),
        signInAttemptIdGenerator: MonotonicSignInAttemptIdGenerator =
            SingleOwnerScopeRegistry.signInAttemptIdGenerator(),
    ): Harness {
        val storeDir = File(rootDir, "store")
        val coordDir = File(rootDir, "coord")
        val mediaDir = File(rootDir, "media")
        val mediaFileOps = FaultInjectingMediaCacheFileOps()
        val store = AndroidKeystoreSessionStore(
            storageDir = storeDir,
            scopeContext = AndroidKeystoreSessionStore.buildScopeContext(scope),
            cipherProvider = JvmFakeKeystoreAeadProvider(),
            fileOps = FaultInjectingFileStorageOps(),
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
            closeDrainTimeoutMillis = closeDrainTimeoutMillis,
            signInAttemptIdGenerator = signInAttemptIdGenerator,
        ).getOrNull() ?: error("Failed to claim coordinator")
        assertTrue(oracle.bind(coordinator))
        val nativeCallback = KeystoreNativeCallbackAdapter(coordinator, adapter)
        return Harness(mediaDir, store, mediaFileOps, mediaCache, coordinator, nativeCallback)
    }

    private fun pngBytes(size: Int = 64, fillByte: Byte = 0x11): ByteArray {
        val out = ByteArray(size.coerceAtLeast(16)) { fillByte }
        val hdr = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        System.arraycopy(hdr, 0, out, 0, hdr.size)
        return out
    }

    // =========================================================================
    // Finding 1: Stale A callback cannot hijack newly authorized B attempt
    // =========================================================================

    @Test
    fun staleAccountACallbackCannotHijackNewlyAuthorizedAccountBAttempt() {
        openHarness("r2-hijack").use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())

            // A authorizes and saves gen=1 via mandatory attempt-bound entrypoint.
            val attemptA = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(
                    attemptId = attemptA,
                    regionCode = 1,
                    generation = 1L,
                    dsid = "100001-synth-a".toByteArray(),
                    cookieHeader = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_A\"".toByteArray(),
                    clientId = "client-a".toByteArray(),
                ),
            )

            // A logs out -> READY_FOR_SIGN_IN.
            assertTrue(h.coordinator.logout().isSuccess)

            // Late A save BEFORE B authorizes -> WRITE_FAILED.
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(
                    regionCode = 1,
                    generation = 1L,
                    dsid = "100001-synth-a".toByteArray(),
                    cookieHeader = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_A_LATE1\"".toByteArray(),
                    clientId = "client-a".toByteArray(),
                ),
            )

            // B authorizes a new sign-in attempt (even without pinning expectedGeneration!).
            val attemptB = h.coordinator.authorizeSignInAttempt().getOrNull()!!

            // Late A legacy saveAtomic AFTER B authorizes -> MUST fail closed (WRITE_FAILED) and NOT hijack B!
            val lateDsid = "100001-synth-a".toByteArray()
            val lateCookie = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_A_LATE2\"".toByteArray()
            val lateClient = "client-a".toByteArray()
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(1, 1L, lateDsid, lateCookie, lateClient),
            )
            assertTrue(lateDsid.all { it == 0.toByte() })
            assertTrue(lateCookie.all { it == 0.toByte() })
            assertTrue(lateClient.all { it == 0.toByte() })
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)

            // Explicit active-refresh callback while READY_FOR_SIGN_IN -> ALSO rejected!
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomicActiveRefresh(
                    regionCode = 1,
                    generation = 2L,
                    dsid = "100001-synth-a".toByteArray(),
                    cookieHeader = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_A_REF\"".toByteArray(),
                    clientId = "client-a".toByteArray(),
                ),
            )

            // B's armed attempt was NOT consumed; B's attempt-bound save gen=2 succeeds cleanly!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(
                    attemptId = attemptB,
                    regionCode = 1,
                    generation = 2L,
                    dsid = "200002-synth-b".toByteArray(),
                    cookieHeader = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_B\"".toByteArray(),
                    clientId = "client-b".toByteArray(),
                ),
            )
            assertEquals(LifecycleGateState.ACTIVE_SESSION, h.coordinator.currentSnapshot().state)
            assertEquals(AccountGeneration(2L), h.coordinator.currentSnapshot().activeGeneration)
        }
    }

    @Test
    fun cancelledBeforeCommitAttemptACannotHijackNewlyAuthorizedAttemptBAndRepeatAAfterLegitBFailsClosed() {
        openHarness("r2-cancel-a-then-b").use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())

            // 1) Account A authorizes attemptA, then cancels BEFORE any commit (gen=1 never committed!).
            val attemptA = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            assertTrue(h.coordinator.cancelSignInAttempt(attemptA).isSuccess)

            // 2) Account B authorizes attemptB.
            val attemptB = h.coordinator.authorizeSignInAttempt().getOrNull()!!

            // 3) Late A tries legacy saveAtomic, attempt-bound saveAtomicForAttempt(attemptA),
            //    and saveAtomicActiveRefresh -> ALL MUST fail closed (WRITE_FAILED) & zeroize inputs!
            run {
                val d = "100001-synth-a".toByteArray()
                val c = "X-APPLE-WEBAUTH-TOKEN=\"A_LEGACY\"".toByteArray()
                val cl = "client-a".toByteArray()
                assertEquals(NativeCallbackStatus.WRITE_FAILED, h.nativeCallback.saveAtomic(1, 1L, d, c, cl))
                assertTrue(d.all { it == 0.toByte() })
                assertTrue(c.all { it == 0.toByte() })
                assertTrue(cl.all { it == 0.toByte() })
            }
            run {
                val d = "100001-synth-a".toByteArray()
                val c = "X-APPLE-WEBAUTH-TOKEN=\"A_ATTEMPT\"".toByteArray()
                val cl = "client-a".toByteArray()
                assertEquals(
                    NativeCallbackStatus.WRITE_FAILED,
                    h.nativeCallback.saveAtomicForAttempt(attemptA, 1, 1L, d, c, cl),
                )
                assertTrue(d.all { it == 0.toByte() })
                assertTrue(c.all { it == 0.toByte() })
                assertTrue(cl.all { it == 0.toByte() })
            }
            run {
                val d = "100001-synth-a".toByteArray()
                val c = "X-APPLE-WEBAUTH-TOKEN=\"A_REFRESH\"".toByteArray()
                val cl = "client-a".toByteArray()
                assertEquals(
                    NativeCallbackStatus.WRITE_FAILED,
                    h.nativeCallback.saveAtomicActiveRefresh(1, 1L, d, c, cl),
                )
                assertTrue(d.all { it == 0.toByte() })
                assertTrue(c.all { it == 0.toByte() })
                assertTrue(cl.all { it == 0.toByte() })
            }
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)

            // 4) Legitimate B signs in with attemptB (even with same generation=1!) -> OK!
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(
                    attemptId = attemptB,
                    regionCode = 1,
                    generation = 1L,
                    dsid = "200002-synth-b".toByteArray(),
                    cookieHeader = "X-APPLE-WEBAUTH-TOKEN=\"B_V1\"".toByteArray(),
                    clientId = "client-b".toByteArray(),
                ),
            )
            val epochB = h.coordinator.currentSnapshot().epoch
            assertEquals(LifecycleGateState.ACTIVE_SESSION, h.coordinator.currentSnapshot().state)

            // 5) Repeat late A AFTER legitimate B is active -> ALL MUST fail closed (WRITE_FAILED)
            //    without touching B's active session, cookies, or UI epoch!
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomicForAttempt(
                    attemptA, 1, 1L, "100001-synth-a".toByteArray(), "X-APPLE-WEBAUTH-TOKEN=\"A_REPEAT\"".toByteArray(), "client-a".toByteArray(),
                ),
            )
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomic(
                    1, 1L, "100001-synth-a".toByteArray(), "X-APPLE-WEBAUTH-TOKEN=\"A_REPEAT2\"".toByteArray(), "client-a".toByteArray(),
                ),
            )
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomicActiveRefresh(
                    1, 1L, "100001-synth-a".toByteArray(), "X-APPLE-WEBAUTH-TOKEN=\"A_REPEAT3\"".toByteArray(), "client-a".toByteArray(),
                ),
            )
            assertEquals(epochB, h.coordinator.currentSnapshot().epoch)
            h.store.load().getOrNull()!!.use { rec ->
                assertTrue(rec.cookieHeader.contentEqualsConstantTime("X-APPLE-WEBAUTH-TOKEN=\"B_V1\"".toByteArray()))
            }

            // 6) Legitimate B active refresh succeeds without changing UI epoch.
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicActiveRefresh(
                    1, 1L, "200002-synth-b".toByteArray(), "X-APPLE-WEBAUTH-TOKEN=\"B_V2\"".toByteArray(), "client-b".toByteArray(),
                ),
            )
            assertEquals(epochB, h.coordinator.currentSnapshot().epoch)
            h.store.load().getOrNull()!!.use { rec ->
                assertTrue(rec.cookieHeader.contentEqualsConstantTime("X-APPLE-WEBAUTH-TOKEN=\"B_V2\"".toByteArray()))
            }
        }
    }

    @Test
    fun supersededAndCancelled2faAttemptsAreRejectedWithoutConsumingNewerAttempt() {
        openHarness("r2-2fa-supersede").use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())

            val attempt1 = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            // Attempt 2 supersedes Attempt 1.
            val attempt2 = h.coordinator.authorizeSignInAttempt(
                expectedRegionWireCode = 2,
                expectedGeneration = 5L,
                expectedClientId = "client-b",
            ).getOrNull()!!

            // Stale Attempt 1 save is rejected without consuming Attempt 2.
            val d1 = "100001-a".toByteArray()
            val c1 = "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray()
            val cl1 = "client-a".toByteArray()
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomicForAttempt(attempt1, 1, 1L, d1, c1, cl1),
            )
            assertTrue(d1.all { it == 0.toByte() })
            assertTrue(c1.all { it == 0.toByte() })
            assertTrue(cl1.all { it == 0.toByte() })

            // Stale cancellation for Attempt 1 cannot cancel Attempt 2.
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
                h.coordinator.cancelSignInAttempt(attempt1),
            )

            // Wrong region on Attempt 2 rejected without consuming Attempt 2.
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomicForAttempt(
                    attempt2, 1, 5L, "200002-b".toByteArray(), "X-APPLE-WEBAUTH-TOKEN=\"B\"".toByteArray(), "client-b".toByteArray(),
                ),
            )

            // Exact Attempt 2 succeeds.
            assertEquals(
                NativeCallbackStatus.OK,
                h.nativeCallback.saveAtomicForAttempt(
                    attempt2, 2, 5L, "200002-b".toByteArray(), "X-APPLE-WEBAUTH-TOKEN=\"B\"".toByteArray(), "client-b".toByteArray(),
                ),
            )
            assertEquals(AccountGeneration(5L), h.coordinator.currentSnapshot().activeGeneration)

            // Logout -> authorize Attempt 3 -> cancel Attempt 3 -> save rejected.
            assertTrue(h.coordinator.logout().isSuccess)
            val attempt3 = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            assertTrue(h.coordinator.cancelSignInAttempt(attempt3).isSuccess)
            assertEquals(
                NativeCallbackStatus.WRITE_FAILED,
                h.nativeCallback.saveAtomicForAttempt(
                    attempt3, 1, 6L, "300003-c".toByteArray(), "X-APPLE-WEBAUTH-TOKEN=\"C\"".toByteArray(), "client-c".toByteArray(),
                ),
            )
        }
    }

    // =========================================================================
    // Finding 2: Same-key replacement physical quota & fail-closed enumeration
    // =========================================================================

    @Test
    fun sameKeyReplacementAndFailedEnumerationEnforcePhysicalQuota() {
        val strictQuota = MediaQuotaConfig(
            maxChunkBytes = 100,
            maxThumbnailBytes = 100,
            maxFullMediaBytes = 100,
            maxGenerationTotalBytes = 100,
            maxGenerationFileCount = 4,
            maxTotalCacheBytes = 100,
        )
        openHarness("r2-same-key-quota", quota = strictQuota).use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val token = h.coordinator.commitSignIn(
                attempt, 1, "100001-a".toByteArray(), 1L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
            ).getOrNull()!!

            // Commit 60-byte PNG at key K.
            val keyK = TrustedMediaAssetKey.create("same-key-k", MediaVariantKind.THUMBNAIL)!!
            val oldBytes = pngBytes(60, fillByte = 0x11)
            val oldEntry = h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = keyK,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                ),
            ).getOrNull()!!.use { sink ->
                assertTrue(sink.writeChunk(oldBytes).isSuccess)
                sink.commit().getOrNull()!!
            }

            // 1) Staging lease for 70 bytes on SAME key K at cap 100: 60 target + 70 temp = 130 > 100 => QUOTA_EXCEEDED!
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                h.mediaCache.acquireStagingLease(
                    MediaStagingLeaseRequest(
                        epoch = token.epoch,
                        generation = token.generation,
                        assetKey = keyK,
                        expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                        expectedLength = 70L,
                    ),
                ),
            )

            // 2) Chunk sink for 70 bytes on SAME key K at cap 100: 60 target + 70 temp = 130 > 100 => QUOTA_EXCEEDED!
            h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = keyK,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                ),
            ).getOrNull()!!.use { sink ->
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                    sink.writeChunk(pngBytes(70, fillByte = 0x22)),
                )
            }

            // Old committed 60-byte K is STILL intact!
            assertArrayEquals(
                oldBytes,
                h.mediaCache.readVerifiedBytes(oldEntry, token.epoch, 1024).getOrNull(),
            )

            // 3) Enumeration failure during acquireStagingLease fails closed with QUOTA_EXCEEDED!
            h.mediaFileOps.failNextListEntries = true
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                h.mediaCache.acquireStagingLease(
                    MediaStagingLeaseRequest(
                        epoch = token.epoch,
                        generation = token.generation,
                        assetKey = TrustedMediaAssetKey.create("other-key", MediaVariantKind.THUMBNAIL)!!,
                        expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                        expectedLength = 20L,
                    ),
                ),
            )
        }
    }

    // =========================================================================
    // Finding 3: Lease-bound proof rejects no-rename, cross-lease, double-confirm, tampering
    // =========================================================================

    @Test
    fun confirmRustPublishedRejectsNoRenameCrossLeaseDoubleConfirmAndPreservesOldTarget() {
        openHarness("r2-lease-proof").use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val attempt = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val token = h.coordinator.commitSignIn(
                attempt, 1, "100001-a".toByteArray(), 1L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
            ).getOrNull()!!

            // Commit old 64-byte PNG at key K.
            val keyK = TrustedMediaAssetKey.create("proof-key-k", MediaVariantKind.THUMBNAIL)!!
            val oldPng = pngBytes(64, fillByte = 0x11)
            val oldEntry = h.mediaCache.openSink(
                MediaWriteRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = keyK,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                ),
            ).getOrNull()!!.use { sink ->
                assertTrue(sink.writeChunk(oldPng).isSuccess)
                sink.commit().getOrNull()!!
            }

            // 1) No-rename attack: stage new 64-byte PNG, prepare, DO NOT rename, call confirm -> MUST FAIL!
            h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = keyK,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 64L,
                ),
            ).getOrNull()!!.use { leaseNoRename ->
                val paths = h.mediaCache.trustedPathsFor(leaseNoRename)!!
                Files.write(paths.tempPath, pngBytes(64, fillByte = 0x22))
                val proof = leaseNoRename.prepareForRustPublish().getOrNull()!!

                // Deliberately skip rename!
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED),
                    leaseNoRename.confirmRustPublished(proof),
                )
                assertFalse(Files.exists(paths.tempPath))
            }
            // Prior committed oldEntry MUST remain 100% intact and readable!
            assertArrayEquals(
                oldPng,
                h.mediaCache.readVerifiedBytes(oldEntry, token.epoch, 1024).getOrNull(),
            )

            // 2) Cross-lease token & double-confirm & content substitution:
            val leaseA = h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = keyK,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 64L,
                ),
            ).getOrNull()!!
            val leaseB = h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = token.epoch,
                    generation = token.generation,
                    assetKey = keyK,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 64L,
                ),
            ).getOrNull()!!
            try {
                val pathsA = h.mediaCache.trustedPathsFor(leaseA)!!
                val pathsB = h.mediaCache.trustedPathsFor(leaseB)!!
                val newPngA = pngBytes(64, fillByte = 0x33)
                val newPngB = pngBytes(64, fillByte = 0x44)
                Files.write(pathsA.tempPath, newPngA)
                Files.write(pathsB.tempPath, newPngB)

                val proofA = leaseA.prepareForRustPublish().getOrNull()!!
                val proofB = leaseB.prepareForRustPublish().getOrNull()!!

                // Cross-lease token rejected without disturbing leaseB!
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT),
                    leaseB.confirmRustPublished(proofA),
                )

                // Content substitution on leaseA: delete tempA and write DIFFERENT 64-byte PNG at finalA -> SHA-256 mismatch!
                Files.delete(pathsA.tempPath)
                Files.write(pathsA.finalPath, pngBytes(64, fillByte = 0x55))
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED),
                    leaseA.confirmRustPublished(proofA),
                )
                assertFalse("Quarantined tampered file of leaseA must be deleted", Files.exists(pathsA.finalPath))

                // Legitimate rename on leaseB succeeds and reads back newPngB!
                Files.move(
                    pathsB.tempPath,
                    pathsB.finalPath,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
                val publishedB = leaseB.confirmRustPublished(proofB)
                assertTrue(publishedB.isSuccess)
                assertArrayEquals(
                    newPngB,
                    h.mediaCache.readVerifiedBytes(publishedB.getOrNull()!!, token.epoch, 1024).getOrNull(),
                )

                // Double-confirm rejected!
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT),
                    leaseB.confirmRustPublished(proofB),
                )
                // Old committed entry was NEVER deleted by leaseA's failure!
                assertArrayEquals(
                    oldPng,
                    h.mediaCache.readVerifiedBytes(oldEntry, token.epoch, 1024).getOrNull(),
                )
            } finally {
                leaseA.close()
                leaseB.close()
            }
        }
    }

    // =========================================================================
    // Finding 4: Normal logout MUST drain activeNativeWriterCount before READY_FOR_SIGN_IN
    // =========================================================================

    @Test
    fun logoutRemainsCleanupPendingUntilInFlightNativeWriterDrains() {
        openHarness("r2-logout-drain", closeDrainTimeoutMillis = 50L).use { h ->
            assertTrue(h.coordinator.runColdStartCleanup().isSuccess)
            val attemptA = h.coordinator.authorizeSignInAttempt().getOrNull()!!
            val tokenA = h.coordinator.commitSignIn(
                attemptA, 1, "100001-a".toByteArray(), 1L, "X-APPLE-WEBAUTH-TOKEN=\"A\"".toByteArray(), "client-a",
            ).getOrNull()!!

            val inFlightLease = h.mediaCache.acquireStagingLease(
                MediaStagingLeaseRequest(
                    epoch = tokenA.epoch,
                    generation = tokenA.generation,
                    assetKey = TrustedMediaAssetKey.create("inflight-native", MediaVariantKind.THUMBNAIL)!!,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 64L,
                ),
            ).getOrNull()!!

            try {
                // Logout while native writer has NOT exited:
                // MUST cancel writer, stay CLEANUP_PENDING (NOT READY_FOR_SIGN_IN!), and block sign-in!
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED),
                    h.coordinator.logout(expectedEpoch = tokenA.epoch),
                )
                assertTrue(inFlightLease.isCancelled())
                assertEquals(LifecycleGateState.CLEANUP_PENDING, h.coordinator.currentSnapshot().state)
                assertEquals(IntegrationResult.Success(false), h.coordinator.isSignInAllowed())
                assertEquals(
                    IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_PENDING),
                    h.coordinator.authorizeSignInAttempt(),
                )

                // Once the in-flight native writer exits, retryCleanup drains and opens READY_FOR_SIGN_IN!
                inFlightLease.close()
                assertTrue(h.coordinator.retryCleanup().isSuccess)
                assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, h.coordinator.currentSnapshot().state)
                assertEquals(IntegrationResult.Success(true), h.coordinator.isSignInAllowed())

                // Fresh sign-in for Account B now succeeds cleanly via attempt-bound entrypoint.
                val attemptB = h.coordinator.authorizeSignInAttempt().getOrNull()!!
                assertEquals(
                    NativeCallbackStatus.OK,
                    h.nativeCallback.saveAtomicForAttempt(
                        attemptB, 1, 2L, "200002-b".toByteArray(), "X-APPLE-WEBAUTH-TOKEN=\"B\"".toByteArray(), "client-b".toByteArray(),
                    ),
                )
            } finally {
                inFlightLease.close()
            }
        }
    }

    // =========================================================================
    // Cross-incarnation attemptId uniqueness, owner binding, and overflow fail-closed
    // =========================================================================

    @Test
    fun crossIncarnationStaleAttemptCannotReplayViaOldOrMisroutedNewAdapter() {
        val sharedRoot = tempFolder.newFolder()
        val scope = "r2-cross-incarnation-attempt"

        // Owner A opens, cleans cold start, and authorizes attemptA (without committing).
        val hA = openHarness(scope = scope, rootDir = sharedRoot)
        assertEquals(NativeCallbackStatus.OK, hA.nativeCallback.completeCleanup())
        val attemptA = hA.coordinator.authorizeSignInAttempt().getOrNull()!!

        // Close Owner A (revokes authority, drains, releases scope slot).
        hA.close()

        // Owner B reopens the EXACT SAME scope and authorizes attemptB.
        openHarness(scope = scope, rootDir = sharedRoot).use { hB ->
            assertEquals(NativeCallbackStatus.OK, hB.nativeCallback.completeCleanup())
            val attemptB = hB.coordinator.authorizeSignInAttempt().getOrNull()!!

            // Process-wide strictly monotonic IDs: attemptB MUST NEVER reuse attemptA's numeric value!
            assertTrue(
                "attemptB (${attemptB.value}) must be strictly greater than attemptA (${attemptA.value})",
                attemptB.value > attemptA.value,
            )
            assertTrue(hB.nativeCallback.ownerIncarnation.value > hA.nativeCallback.ownerIncarnation.value)

            // 1) Stale callback via OLD adapter A fails closed on every entrypoint & zeroizes inputs.
            run {
                val d = "100001-a".toByteArray()
                val c = "X-APPLE-WEBAUTH-TOKEN=\"A_OLD\"".toByteArray()
                val cl = "client-a".toByteArray()
                assertEquals(
                    NativeCallbackStatus.COMMIT_UNCERTAIN,
                    hA.nativeCallback.saveAtomicForAttempt(attemptA.value, 1, 1L, d, c, cl),
                )
                assertTrue(d.all { it == 0.toByte() })
                assertTrue(c.all { it == 0.toByte() })
                assertTrue(cl.all { it == 0.toByte() })
                assertArrayEquals(byteArrayOf(NativeCallbackStatus.LOAD_TAG_READ_FAILED), hA.nativeCallback.load())
                assertEquals(NativeCallbackStatus.CLEANUP_STATUS_READ_FAILED, hA.nativeCallback.isCleanupPending())
                assertEquals(NativeCallbackStatus.CLEANUP_FAILED, hA.nativeCallback.markCleanupPending())
                assertEquals(NativeCallbackStatus.CLEANUP_FAILED, hA.nativeCallback.completeCleanup())
            }

            // 2) Stale attemptA MISROUTED through NEW adapter B fails closed (WRITE_FAILED),
            //    zeroizes inputs, and does NOT consume B's attemptB!
            run {
                val d = "100001-a".toByteArray()
                val c = "X-APPLE-WEBAUTH-TOKEN=\"A_MISROUTED\"".toByteArray()
                val cl = "client-a".toByteArray()
                assertEquals(
                    NativeCallbackStatus.WRITE_FAILED,
                    hB.nativeCallback.saveAtomicForAttempt(attemptA.value, 1, 1L, d, c, cl),
                )
                assertTrue(d.all { it == 0.toByte() })
                assertTrue(c.all { it == 0.toByte() })
                assertTrue(cl.all { it == 0.toByte() })
                assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, hB.coordinator.currentSnapshot().state)
            }

            // 3) Legitimate B commits cleanly with attemptB.
            assertEquals(
                NativeCallbackStatus.OK,
                hB.nativeCallback.saveAtomicForAttempt(
                    attemptId = attemptB.value,
                    regionCode = 1,
                    generation = 1L,
                    dsid = "200002-b".toByteArray(),
                    cookieHeader = "X-APPLE-WEBAUTH-TOKEN=\"B_OK\"".toByteArray(),
                    clientId = "client-b".toByteArray(),
                ),
            )
            assertEquals(LifecycleGateState.ACTIVE_SESSION, hB.coordinator.currentSnapshot().state)
        }
    }

    @Test
    fun signInAttemptCounterOverflowFailsClosedWithoutWrappingOrReusingIds() {
        // Use an isolated generator starting at Long.MAX_VALUE - 1 without touching the real global generator.
        val isolatedGenerator = MonotonicSignInAttemptIdGenerator(Long.MAX_VALUE - 1L)
        openHarness(
            scope = "r2-attempt-overflow",
            signInAttemptIdGenerator = isolatedGenerator,
        ).use { h ->
            assertEquals(NativeCallbackStatus.OK, h.nativeCallback.completeCleanup())

            val lastValid = h.coordinator.authorizeSignInAttempt()
            assertEquals(IntegrationResult.Success(SignInAttemptId(Long.MAX_VALUE)), lastValid)

            // Generator is now exhausted at Long.MAX_VALUE: next authorize MUST fail closed without wrapping!
            val overflowed = h.coordinator.authorizeSignInAttempt()
            assertEquals(IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT), overflowed)
            assertEquals(null, isolatedGenerator.nextOrNull())
        }
    }
}
