package app.acloudroid.suite.securestorage.integration

import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.FaultInjectingFileStorageOps
import app.acloudroid.suite.securestorage.JvmFakeKeystoreAeadProvider
import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.SessionStoreError
import app.acloudroid.suite.securestorage.SessionStoreResult
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Tests for the draft JNI [SessionStoreNativeCallback] adapter ([KeystoreNativeCallbackAdapter]),
 * verifying:
 * - Exact `load()` wire frame values (`0x00` = NONE, `0x01` = RECORD reserved, `0x02` = READ_FAILED).
 * - Guaranteed zeroization of caller-owned `dsid`, `cookieHeader`, and `clientId` on ALL exit
 *   paths of `saveAtomic` (after use, never before use): success, early reject, reentry,
 *   `COMMIT_UNCERTAIN`, and `Throwable`.
 * - Preservation of `CLEANUP_PENDING` across all uncertain commit and cleanup failure modes.
 */
class SessionStoreNativeCallbackAdapterTest {
    @get:Rule
    val tempFolder: TemporaryFolder = TemporaryFolder()

    private fun validDsid(): ByteArray = "100001-synth".toByteArray(Charsets.UTF_8)
    private fun validCookie(): ByteArray =
        "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_ONLY\"".toByteArray(Charsets.UTF_8)
    private fun validClientId(): ByteArray =
        "550e8400-e29b-41d4-a716-446655440000".toByteArray(Charsets.UTF_8)

    private fun assertAllZero(label: String, bytes: ByteArray) {
        assertTrue(
            "$label must be completely zeroized after saveAtomic returns",
            bytes.all { it == 0.toByte() },
        )
    }

    @Test
    fun loadWireTagsMatchDraftJniContractExactly() {
        assertEquals(0x00.toByte(), NativeCallbackStatus.LOAD_TAG_NONE)
        assertEquals(0x01.toByte(), NativeCallbackStatus.LOAD_TAG_RECORD)
        assertEquals(0x02.toByte(), NativeCallbackStatus.LOAD_TAG_READ_FAILED)
        assertNotEquals(NativeCallbackStatus.LOAD_TAG_RECORD, NativeCallbackStatus.LOAD_TAG_READ_FAILED)

        val root = tempFolder.newFolder()
        val failNextLoad = AtomicBoolean(false)
        val throwNextLoad = AtomicBoolean(false)
        val fakeBridge = object : KeystoreSessionBridge {
            override fun saveAtomic(
                regionWireCode: Byte,
                dsidUtf8: ByteArray,
                generation: Long,
                cookieHeaderUtf8: ByteArray,
                clientId: String,
            ): SessionStoreResult<Unit> = SessionStoreResult.Success(Unit)

            override fun loadNoRestore(): SessionStoreResult<Nothing?> {
                if (throwNextLoad.getAndSet(false)) {
                    throw AssertionError("Simulated Throwable during load")
                }
                if (failNextLoad.getAndSet(false)) {
                    return SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
                }
                return SessionStoreResult.Success(null)
            }

            override fun markCleanupPending(): SessionStoreResult<Unit> = SessionStoreResult.Success(Unit)
            override fun completeCleanup(): SessionStoreResult<Unit> = SessionStoreResult.Success(Unit)
            override fun completeCleanupIfEpoch(expectedStoreEpoch: Long): SessionStoreResult<Boolean> =
                SessionStoreResult.Success(true)
            override fun isCleanupPending(): SessionStoreResult<Boolean> = SessionStoreResult.Success(false)
            override fun currentStoreEpoch(): Long = 0L
        }

        val coordinator = ColdStartSessionCoordinator.createSingleOwnerInternal(
            sessionBridge = fakeBridge,
            cacheCleaners = emptyList(),
            stateDir = File(root, "coord"),
            lockFile = File(root, ".coord.lock"),
            storeScope = "load-wire-test",
        ).getOrNull()!!

        coordinator.use {
            val callback = KeystoreNativeCallbackAdapter(coordinator, fakeBridge)

            // Normal no-restore -> exact wire byte [0x00].
            assertArrayEquals(byteArrayOf(0x00), callback.load())

            // Storage probe READ_FAILED -> exact wire byte [0x02] (never [0x01]).
            failNextLoad.set(true)
            assertArrayEquals(byteArrayOf(0x02), callback.load())

            // Throwable during load -> exact wire byte [0x02] (never [0x01]).
            throwNextLoad.set(true)
            assertArrayEquals(byteArrayOf(0x02), callback.load())
        }
    }

    @Test
    fun loadFrameValidatorFailsClosedOnCorruptTruncatedTrailingAndUnknownFrames() {
        // Valid 1-byte frames
        assertEquals(
            NativeLoadFrameOutcome.NONE,
            NativeLoadFrameValidator.parseNoRestoreFrame(byteArrayOf(0x00)),
        )
        assertEquals(
            NativeLoadFrameOutcome.READ_FAILED,
            NativeLoadFrameValidator.parseNoRestoreFrame(byteArrayOf(0x02)),
        )

        // Corrupt / empty / unknown / trailing / disallowed-under-no-restore frames -> fail-closed READ_FAILED
        val invalidFrames = listOf(
            byteArrayOf(),
            byteArrayOf(0x01), // RECORD tag disallowed under first-APK no-restore
            byteArrayOf(0x01, 0x00, 0x01), // truncated/corrupt record frame
            byteArrayOf(0x00, 0x00), // trailing byte after NONE
            byteArrayOf(0x02, 0x00), // trailing byte after READ_FAILED
            byteArrayOf(0x03), // unknown tag
            byteArrayOf(0x7F), // unknown tag
            byteArrayOf(0xFF.toByte()), // unknown tag
        )
        for (frame in invalidFrames) {
            assertEquals(
                NativeLoadFrameOutcome.READ_FAILED,
                NativeLoadFrameValidator.parseNoRestoreFrame(frame),
            )
        }
    }

    @Test
    fun clientIdBoundaryPolicyEnforces1To64AsciiExactWithoutTruncationOrNormalization() {
        val root = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val store = AndroidKeystoreSessionStore(
            storageDir = File(root, "store"),
            scopeContext = AndroidKeystoreSessionStore.buildScopeContext("clientid-boundary"),
            cipherProvider = fakeKeystore,
            fileOps = FaultInjectingFileStorageOps(),
            lockFile = File(root, ".store.lock"),
        )
        val adapter = KeystoreSessionAdapter(store)
        val coordinator = ColdStartSessionCoordinator.createSingleOwnerInternal(
            sessionBridge = adapter,
            cacheCleaners = emptyList(),
            stateDir = File(root, "coord"),
            lockFile = File(root, ".coord.lock"),
            storeScope = "clientid-boundary",
        ).getOrNull()!!

        coordinator.use {
            val callback = KeystoreNativeCallbackAdapter(coordinator, adapter)
            assertEquals(NativeCallbackStatus.OK, callback.completeCleanup())
            assertTrue(coordinator.authorizeSignInAttempt().isSuccess)

            // Rejected invalid clientIds (no truncation, no trimming/normalization, all zeroized):
            val rejectedClientIds = listOf(
                ByteArray(0), // 0 bytes
                ByteArray(65) { 'A'.code.toByte() }, // 65 bytes (must NOT truncate to 64)
                ByteArray(128) { 'B'.code.toByte() }, // 128 bytes
                " abc".toByteArray(Charsets.UTF_8), // leading space (must NOT trim)
                "abc ".toByteArray(Charsets.UTF_8), // trailing space (must NOT trim)
                "\tabc".toByteArray(Charsets.UTF_8), // leading tab
                "abc\n".toByteArray(Charsets.UTF_8), // trailing newline
                "a.b".toByteArray(Charsets.UTF_8), // dot disallowed
                "a/b".toByteArray(Charsets.UTF_8), // slash disallowed
                "../escape".toByteArray(Charsets.UTF_8), // traversal disallowed
                "id_é".toByteArray(Charsets.UTF_8), // non-ASCII UTF-8 disallowed
                byteArrayOf('a'.code.toByte(), 0x00, 'b'.code.toByte()), // NUL disallowed
                byteArrayOf(0x80.toByte()), // high-bit byte disallowed
            )
            for (badId in rejectedClientIds) {
                val dsid = validDsid()
                val cookie = validCookie()
                val idCopy = badId.copyOf()
                assertEquals(
                    NativeCallbackStatus.WRITE_FAILED,
                    callback.saveAtomic(SessionRegion.GLOBAL.wireCode.toInt(), 1L, dsid, cookie, idCopy),
                )
                assertAllZero("dsid(bad-clientId)", dsid)
                assertAllZero("cookie(bad-clientId)", cookie)
                assertAllZero("clientId(bad-clientId)", idCopy)
            }

            // Accepted minimum boundary: 1 byte ASCII.
            val attempt1 = coordinator.authorizeSignInAttempt().getOrNull()!!
            run {
                val id1 = "Z".toByteArray(Charsets.UTF_8)
                assertEquals(
                    NativeCallbackStatus.OK,
                    callback.saveAtomicForAttempt(attempt1, SessionRegion.GLOBAL.wireCode.toInt(), 1L, validDsid(), validCookie(), id1),
                )
                assertAllZero("clientId(len=1)", id1)
                store.load().getOrNull()!!.use { rec ->
                    assertEquals("Z", rec.clientId)
                }
            }

            // Logout & prepare for exact 64-byte boundary with mixed case, digits, '-', '_'.
            assertEquals(NativeCallbackStatus.OK, callback.markCleanupPending())
            assertEquals(NativeCallbackStatus.OK, callback.completeCleanup())
            val attempt2 = coordinator.authorizeSignInAttempt().getOrNull()!!

            val exact64 = "Aa09_-Bb18_-Cc27_-Dd36_-Ee45_-Ff54_-Gg63_-Hh72_-Ii81_-Jj90_-Kk12"
            assertEquals(64, exact64.length)
            run {
                val id64 = exact64.toByteArray(Charsets.UTF_8)
                assertEquals(
                    NativeCallbackStatus.OK,
                    callback.saveAtomicForAttempt(attempt2, SessionRegion.GLOBAL.wireCode.toInt(), 2L, validDsid(), validCookie(), id64),
                )
                assertAllZero("clientId(len=64)", id64)
                // Preserved verbatim: exact length 64, no case-folding or normalization.
                store.load().getOrNull()!!.use { rec ->
                    assertEquals(exact64, rec.clientId)
                }
            }
        }
    }

    @Test
    fun saveAtomicUsesThenZeroizesInputsOnSuccessAndAllEarlyRejectPaths() {
        val root = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val storeFileOps = FaultInjectingFileStorageOps()
        val store = AndroidKeystoreSessionStore(
            storageDir = File(root, "store"),
            scopeContext = AndroidKeystoreSessionStore.buildScopeContext("zeroize-test"),
            cipherProvider = fakeKeystore,
            fileOps = storeFileOps,
            lockFile = File(root, ".store.lock"),
        )
        val adapter = KeystoreSessionAdapter(store)
        val oracle = SingleBindLivenessOracle()
        val mediaCache = GenerationScopedMediaCache(
            namespaceId = "zeroize-media",
            cacheRootDir = File(root, "media"),
            livenessOracle = oracle,
        )
        val coordinator = ColdStartSessionCoordinator.createSingleOwnerInternal(
            sessionBridge = adapter,
            cacheCleaners = listOf(mediaCache),
            stateDir = File(root, "coord"),
            lockFile = File(root, ".coord.lock"),
            storeScope = "zeroize-test",
        ).getOrNull()!!
        oracle.bind(coordinator)

        coordinator.use {
            val callback = KeystoreNativeCallbackAdapter(coordinator, adapter)

            // 1) Early reject: gate closed on cold start -> WRITE_FAILED + inputs zeroized.
            run {
                val dsid = validDsid()
                val cookie = validCookie()
                val clientId = validClientId()
                assertEquals(
                    NativeCallbackStatus.WRITE_FAILED,
                    callback.saveAtomic(SessionRegion.GLOBAL.wireCode.toInt(), 1L, dsid, cookie, clientId),
                )
                assertAllZero("dsid(gate-closed)", dsid)
                assertAllZero("cookie(gate-closed)", cookie)
                assertAllZero("clientId(gate-closed)", clientId)
            }

            assertEquals(NativeCallbackStatus.OK, callback.completeCleanup())
            assertEquals(NativeCallbackStatus.CLEANUP_NOT_PENDING, callback.isCleanupPending())
            val attemptId = coordinator.authorizeSignInAttempt().getOrNull()!!

            // 2) Early reject: invalid regionCode -> WRITE_FAILED + inputs zeroized.
            run {
                val dsid = validDsid()
                val cookie = validCookie()
                val clientId = validClientId()
                assertEquals(
                    NativeCallbackStatus.WRITE_FAILED,
                    callback.saveAtomicForAttempt(attemptId, 99, 1L, dsid, cookie, clientId),
                )
                assertAllZero("dsid(bad-region)", dsid)
                assertAllZero("cookie(bad-region)", cookie)
                assertAllZero("clientId(bad-region)", clientId)
            }

            // 3) Early reject: negative generation -> WRITE_FAILED + inputs zeroized.
            run {
                val dsid = validDsid()
                val cookie = validCookie()
                val clientId = validClientId()
                assertEquals(
                    NativeCallbackStatus.WRITE_FAILED,
                    callback.saveAtomicForAttempt(attemptId, 1, -1L, dsid, cookie, clientId),
                )
                assertAllZero("dsid(neg-gen)", dsid)
                assertAllZero("cookie(neg-gen)", cookie)
                assertAllZero("clientId(neg-gen)", clientId)
            }

            // 4) Early reject: clientId > 64 bytes (128 vs 64 blocker remains enforced at 64) -> WRITE_FAILED + zeroized.
            run {
                val dsid = validDsid()
                val cookie = validCookie()
                val clientId65 = ByteArray(65) { 'a'.code.toByte() }
                assertEquals(
                    NativeCallbackStatus.WRITE_FAILED,
                    callback.saveAtomicForAttempt(attemptId, 1, 1L, dsid, cookie, clientId65),
                )
                assertAllZero("dsid(clientId-65)", dsid)
                assertAllZero("cookie(clientId-65)", cookie)
                assertAllZero("clientId(clientId-65)", clientId65)
            }

            // 5) Success path: buffers MUST be used BEFORE wiping (persisted values match), then zeroized.
            val expectedDsid = validDsid()
            val expectedCookie = validCookie()
            val expectedClientIdStr = String(validClientId(), Charsets.UTF_8)
            run {
                val dsid = expectedDsid.copyOf()
                val cookie = expectedCookie.copyOf()
                val clientId = validClientId()
                assertEquals(
                    NativeCallbackStatus.OK,
                    callback.saveAtomicForAttempt(attemptId, SessionRegion.GLOBAL.wireCode.toInt(), 7L, dsid, cookie, clientId),
                )
                assertAllZero("dsid(success)", dsid)
                assertAllZero("cookie(success)", cookie)
                assertAllZero("clientId(success)", clientId)
            }

            // Verify persisted record actually received the un-wiped values before zeroization!
            val persisted = store.load().getOrNull()
            assertNotNull(persisted)
            persisted!!.use { rec ->
                assertEquals(7L, rec.generation)
                assertEquals(expectedClientIdStr, rec.clientId)
                assertTrue(rec.dsid.contentEqualsConstantTime(expectedDsid))
                assertTrue(rec.cookieHeader.contentEqualsConstantTime(expectedCookie))
            }

            // Even with a persisted session on disk, load() obeys no-restore -> [0x00].
            val decryptCountBefore = fakeKeystore.decryptCallCount
            assertArrayEquals(byteArrayOf(0x00), callback.load())
            assertEquals(decryptCountBefore, fakeKeystore.decryptCallCount)
        }
    }

    @Test
    fun throwableAndCommitUncertainPreserveCleanupPendingAndZeroizeInputs() {
        val root = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val storeFileOps = FaultInjectingFileStorageOps()
        val store = AndroidKeystoreSessionStore(
            storageDir = File(root, "store"),
            scopeContext = AndroidKeystoreSessionStore.buildScopeContext("uncertain-jni"),
            cipherProvider = fakeKeystore,
            fileOps = storeFileOps,
            lockFile = File(root, ".store.lock"),
        )
        val adapter = KeystoreSessionAdapter(store)
        val coordinator = ColdStartSessionCoordinator.createSingleOwnerInternal(
            sessionBridge = adapter,
            cacheCleaners = emptyList(),
            stateDir = File(root, "coord"),
            lockFile = File(root, ".coord.lock"),
            storeScope = "uncertain-jni",
        ).getOrNull()!!

        coordinator.use {
            val callback = KeystoreNativeCallbackAdapter(coordinator, adapter)
            assertEquals(NativeCallbackStatus.OK, callback.completeCleanup())
            val attemptId = coordinator.authorizeSignInAttempt().getOrNull()!!

            // Inject post-rename directory fsync failure -> COMMIT_UNCERTAIN + CLEANUP_PENDING + zeroized.
            storeFileOps.failPostRenameFsyncForFileName =
                AndroidKeystoreSessionStore.SESSION_FILE_NAME
            val dsid = validDsid()
            val cookie = validCookie()
            val clientId = validClientId()
            assertEquals(
                NativeCallbackStatus.COMMIT_UNCERTAIN,
                callback.saveAtomicForAttempt(attemptId, SessionRegion.GLOBAL.wireCode.toInt(), 1L, dsid, cookie, clientId),
            )
            assertAllZero("dsid(commit-uncertain)", dsid)
            assertAllZero("cookie(commit-uncertain)", cookie)
            assertAllZero("clientId(commit-uncertain)", clientId)
            assertEquals(LifecycleGateState.CLEANUP_PENDING, coordinator.currentSnapshot().state)
            assertEquals(NativeCallbackStatus.CLEANUP_IS_PENDING, callback.isCleanupPending())

            // Cleanup failure during completeCleanup preserves CLEANUP_PENDING.
            fakeKeystore.failNextDelete = true
            assertEquals(NativeCallbackStatus.CLEANUP_FAILED, callback.completeCleanup())
            assertEquals(LifecycleGateState.CLEANUP_PENDING, coordinator.currentSnapshot().state)
            assertEquals(NativeCallbackStatus.CLEANUP_IS_PENDING, callback.isCleanupPending())

            // Retry succeeds and clears CLEANUP_PENDING.
            assertEquals(NativeCallbackStatus.OK, callback.completeCleanup())
            assertEquals(LifecycleGateState.READY_FOR_SIGN_IN, coordinator.currentSnapshot().state)
            assertEquals(NativeCallbackStatus.CLEANUP_NOT_PENDING, callback.isCleanupPending())
        }
    }

    @Test
    fun throwableDuringSaveAndCleanupPreservesCleanupPendingAndZeroizesInputs() {
        val root = tempFolder.newFolder()
        val throwOnSave = AtomicBoolean(true)
        val throwOnComplete = AtomicBoolean(false)
        val throwingBridge = object : KeystoreSessionBridge {
            override fun saveAtomic(
                regionWireCode: Byte,
                dsidUtf8: ByteArray,
                generation: Long,
                cookieHeaderUtf8: ByteArray,
                clientId: String,
            ): SessionStoreResult<Unit> {
                if (throwOnSave.get()) {
                    throw AssertionError("Simulated fatal Throwable during saveAtomic")
                }
                return SessionStoreResult.Success(Unit)
            }

            override fun loadNoRestore(): SessionStoreResult<Nothing?> =
                SessionStoreResult.Success(null)

            override fun markCleanupPending(): SessionStoreResult<Unit> =
                SessionStoreResult.Success(Unit)

            override fun completeCleanup(): SessionStoreResult<Unit> {
                if (throwOnComplete.get()) {
                    throw AssertionError("Simulated fatal Throwable during completeCleanup")
                }
                return SessionStoreResult.Success(Unit)
            }

            override fun completeCleanupIfEpoch(expectedStoreEpoch: Long): SessionStoreResult<Boolean> =
                SessionStoreResult.Success(true)

            override fun isCleanupPending(): SessionStoreResult<Boolean> =
                SessionStoreResult.Success(false)

            override fun currentStoreEpoch(): Long = 0L
        }

        val coordinator = ColdStartSessionCoordinator.createSingleOwnerInternal(
            sessionBridge = throwingBridge,
            cacheCleaners = emptyList(),
            stateDir = File(root, "coord"),
            lockFile = File(root, ".coord.lock"),
            storeScope = "throwable-test",
        ).getOrNull()!!

        coordinator.use {
            val callback = KeystoreNativeCallbackAdapter(coordinator, throwingBridge)
            assertEquals(NativeCallbackStatus.OK, callback.completeCleanup())
            val attemptId = coordinator.authorizeSignInAttempt().getOrNull()!!

            // Throwable during saveAtomic -> COMMIT_UNCERTAIN + CLEANUP_PENDING + zeroized.
            val dsid = validDsid()
            val cookie = validCookie()
            val clientId = validClientId()
            assertEquals(
                NativeCallbackStatus.COMMIT_UNCERTAIN,
                callback.saveAtomicForAttempt(attemptId, SessionRegion.GLOBAL.wireCode.toInt(), 1L, dsid, cookie, clientId),
            )
            assertAllZero("dsid(throwable)", dsid)
            assertAllZero("cookie(throwable)", cookie)
            assertAllZero("clientId(throwable)", clientId)
            assertEquals(LifecycleGateState.CLEANUP_PENDING, coordinator.currentSnapshot().state)
            assertEquals(NativeCallbackStatus.CLEANUP_IS_PENDING, callback.isCleanupPending())

            // Throwable during completeCleanup -> CLEANUP_FAILED + CLEANUP_PENDING preserved.
            throwOnComplete.set(true)
            assertEquals(NativeCallbackStatus.CLEANUP_FAILED, callback.completeCleanup())
            assertEquals(LifecycleGateState.CLEANUP_PENDING, coordinator.currentSnapshot().state)
            assertEquals(NativeCallbackStatus.CLEANUP_IS_PENDING, callback.isCleanupPending())
        }
    }

    @Test
    fun reentrantSaveAndLoadFailClosedZeroizeReentrantInputsAndPreserveOuterGuard() {
        val root = tempFolder.newFolder()
        val reentrySaveStatus = AtomicInteger(-1)
        val reentryLoadTag = ByteArray(1)
        val reentryMarkStatus = AtomicInteger(-1)
        var callbackRef: KeystoreNativeCallbackAdapter? = null
        val innerDsid = validDsid()
        val innerCookie = validCookie()
        val innerClientId = validClientId()

        val reentrantBridge = object : KeystoreSessionBridge {
            override fun saveAtomic(
                regionWireCode: Byte,
                dsidUtf8: ByteArray,
                generation: Long,
                cookieHeaderUtf8: ByteArray,
                clientId: String,
            ): SessionStoreResult<Unit> {
                // Attempt forbidden reentrant saveAtomic, load, and markCleanupPending on same thread.
                reentrySaveStatus.set(
                    callbackRef!!.saveAtomic(1, 2L, innerDsid, innerCookie, innerClientId),
                )
                val loaded = callbackRef!!.load()
                if (loaded.isNotEmpty()) reentryLoadTag[0] = loaded[0]
                // Outer guard must STILL be active after reentrant saveAtomic returned!
                reentryMarkStatus.set(callbackRef!!.markCleanupPending())
                return SessionStoreResult.Success(Unit)
            }

            override fun loadNoRestore(): SessionStoreResult<Nothing?> =
                SessionStoreResult.Success(null)
            override fun markCleanupPending(): SessionStoreResult<Unit> =
                SessionStoreResult.Success(Unit)
            override fun completeCleanup(): SessionStoreResult<Unit> =
                SessionStoreResult.Success(Unit)
            override fun completeCleanupIfEpoch(expectedStoreEpoch: Long): SessionStoreResult<Boolean> =
                SessionStoreResult.Success(true)
            override fun isCleanupPending(): SessionStoreResult<Boolean> =
                SessionStoreResult.Success(false)
            override fun currentStoreEpoch(): Long = 0L
        }

        val coordinator = ColdStartSessionCoordinator.createSingleOwnerInternal(
            sessionBridge = reentrantBridge,
            cacheCleaners = emptyList(),
            stateDir = File(root, "coord"),
            lockFile = File(root, ".coord.lock"),
            storeScope = "reentry-test",
        ).getOrNull()!!

        coordinator.use {
            val callback = KeystoreNativeCallbackAdapter(coordinator, reentrantBridge)
            callbackRef = callback
            assertEquals(NativeCallbackStatus.OK, callback.completeCleanup())
            val attemptId = coordinator.authorizeSignInAttempt().getOrNull()!!

            val outerDsid = validDsid()
            val outerCookie = validCookie()
            val outerClientId = validClientId()
            assertEquals(
                NativeCallbackStatus.OK,
                callback.saveAtomicForAttempt(attemptId, 1, 1L, outerDsid, outerCookie, outerClientId),
            )

            // Reentrant calls all failed closed with exact expected codes/tags:
            assertEquals(NativeCallbackStatus.COMMIT_UNCERTAIN, reentrySaveStatus.get())
            assertEquals(0x02.toByte(), reentryLoadTag[0])
            assertEquals(NativeCallbackStatus.CLEANUP_FAILED, reentryMarkStatus.get())

            // Both inner (reentrant) and outer inputs were zeroized:
            assertAllZero("innerDsid", innerDsid)
            assertAllZero("innerCookie", innerCookie)
            assertAllZero("innerClientId", innerClientId)
            assertAllZero("outerDsid", outerDsid)
            assertAllZero("outerCookie", outerCookie)
            assertAllZero("outerClientId", outerClientId)
            assertTrue(coordinator.currentSnapshot().state == LifecycleGateState.ACTIVE_SESSION)
        }
    }
}
