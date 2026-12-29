package app.acloudroid.suite.jnibridge

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class JniBridgeClientTest {
    private class InMemoryBridgeStore : BridgeSessionStore {
        var throwOnSave: Boolean = false
        var onSaveHook: (() -> Unit)? = null
        private var stored: BridgeStoredSessionRecord? = null
        private var cleanupPending: Boolean = false

        override fun saveAtomicForAttempt(
            attemptId: Long,
            record: BridgeStoredSessionRecord,
        ): BridgeStoreResult<Unit> {
            onSaveHook?.invoke()
            if (attemptId <= 0L || record.generation < 1L || cleanupPending) {
                return BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED)
            }
            if (throwOnSave) {
                throw RuntimeException("simulated-sensitive-exception-detail")
            }
            stored?.close()
            stored = BridgeStoredSessionRecord(
                region = record.region,
                dsid = record.dsid.useCopy { ZeroizableBytes.copyOf(it) },
                generation = record.generation,
                cookieHeader = record.cookieHeader.useCopy { ZeroizableBytes.copyOf(it) },
                clientId = record.clientId,
            )
            return BridgeStoreResult.Success(Unit)
        }

        override fun saveActiveRefresh(
            expectedGeneration: Long,
            record: BridgeStoredSessionRecord,
        ): BridgeStoreResult<Unit> {
            onSaveHook?.invoke()
            val cur = stored ?: return BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED)
            if (cleanupPending || expectedGeneration < 1L || cur.generation != expectedGeneration || record.generation != expectedGeneration) {
                return BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED)
            }
            if (throwOnSave) {
                throw RuntimeException("simulated-sensitive-exception-detail")
            }
            stored?.close()
            stored = BridgeStoredSessionRecord(
                region = record.region,
                dsid = record.dsid.useCopy { ZeroizableBytes.copyOf(it) },
                generation = record.generation,
                cookieHeader = record.cookieHeader.useCopy { ZeroizableBytes.copyOf(it) },
                clientId = record.clientId,
            )
            return BridgeStoreResult.Success(Unit)
        }

        override fun load(): BridgeStoreResult<BridgeStoredSessionRecord?> {
            val cur = stored ?: return BridgeStoreResult.Success(null)
            return BridgeStoreResult.Success(
                BridgeStoredSessionRecord(
                    region = cur.region,
                    dsid = cur.dsid.useCopy { ZeroizableBytes.copyOf(it) },
                    generation = cur.generation,
                    cookieHeader = cur.cookieHeader.useCopy { ZeroizableBytes.copyOf(it) },
                    clientId = cur.clientId,
                ),
            )
        }

        override fun markCleanupPending(): BridgeStoreResult<Unit> {
            cleanupPending = true
            stored?.close()
            stored = null
            return BridgeStoreResult.Success(Unit)
        }

        override fun completeCleanup(): BridgeStoreResult<Unit> {
            cleanupPending = false
            stored?.close()
            stored = null
            return BridgeStoreResult.Success(Unit)
        }

        override fun isCleanupPending(): BridgeStoreResult<Boolean> =
            BridgeStoreResult.Success(cleanupPending)
    }

    private class FakeNativeTransport : NativeBridgeTransport {
        var handshakeResponse: ByteArray = okJson(
            """{"abiMajor":1,"abiMinor":0,"dtoSchemaVersion":1,"maxDtoBytes":1048576,"maxSecretBytes":16384,"maxConcurrentOps":32,"compatible":true}""",
        )
        var createResponse: ByteArray = okJson(
            """{"ownerId":42,"region":"GLOBAL","maxConcurrentOps":32,"status":{"ownerId":42,"summary":{"state":"SIGNED_OUT","region":"GLOBAL","generation":0,"hasAuthToken":false,"hasHsaTrust":false,"hasCloudKitPcs":false,"hasCkDatabaseEndpoint":false,"hasDriveEndpoint":false,"hasDocsEndpoint":false,"hasCalendarEndpoint":false,"hasContactsEndpoint":false,"hasPhotosUploadEndpoint":false},"authInProgress":false}}""",
        )
        var beginSignInHandler: ((Long, Long, ByteArray, ByteArray, ByteArray) -> ByteArray)? = null
        var verifyHandler: ((Long, Long, ByteArray, ByteArray) -> ByteArray)? = null
        var closeHandler: ((Long) -> ByteArray)? = null
        var lastStoreCallback: SessionStoreNativeCallback? = null
        val closeCalls = AtomicInteger(0)
        val cancelCalls = AtomicInteger(0)

        override fun handshake(requestJson: ByteArray): ByteArray = handshakeResponse

        override fun createBridge(
            requestJson: ByteArray,
            storeCallback: SessionStoreNativeCallback,
        ): ByteArray {
            lastStoreCallback = storeCallback
            return createResponse
        }

        override fun closeBridge(ownerId: Long): ByteArray {
            closeCalls.incrementAndGet()
            return closeHandler?.invoke(ownerId) ?: okJson("""{"done":true}""")
        }

        override fun cancelOperation(ownerId: Long, opId: Long): ByteArray {
            cancelCalls.incrementAndGet()
            return okJson("""{"done":true}""")
        }

        override fun getStatus(ownerId: Long): ByteArray = okJson(
            """{"ownerId":$ownerId,"summary":{"state":"SIGNED_OUT","region":"GLOBAL","generation":0,"hasAuthToken":false,"hasHsaTrust":false,"hasCloudKitPcs":false,"hasCkDatabaseEndpoint":false,"hasDriveEndpoint":false,"hasDocsEndpoint":false,"hasCalendarEndpoint":false,"hasContactsEndpoint":false,"hasPhotosUploadEndpoint":false},"authInProgress":false}""",
        )

        override fun cancelSignIn(ownerId: Long): ByteArray = okJson("""{"done":true}""")
        override fun retryCleanup(ownerId: Long): ByteArray = getStatus(ownerId)

        override fun beginSignIn(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
            appleIdUtf8: ByteArray,
            passwordUtf8: ByteArray,
        ): ByteArray = beginSignInHandler?.invoke(ownerId, opId, requestJson, appleIdUtf8, passwordUtf8)
            ?: errJson("UNKNOWN", "UNKNOWN", "unhandled")

        override fun requestSmsCode(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
            errJson("STALE_ATTEMPT", "UNKNOWN", "Authentication attempt is stale.")

        override fun verifySecondFactor(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
            codeUtf8: ByteArray,
        ): ByteArray = verifyHandler?.invoke(ownerId, opId, requestJson, codeUtf8)
            ?: errJson("STALE_ATTEMPT", "UNKNOWN", "Authentication attempt is stale.")

        override fun refreshSession(ownerId: Long, opId: Long): ByteArray = getStatus(ownerId)
        override fun logout(ownerId: Long, opId: Long): ByteArray = okJson("""{"done":true}""", committed = true)
        override fun checkPrimaryZone(ownerId: Long, opId: Long): ByteArray = okJson("""{"zoneName":"PrimarySync"}""")
        override fun fetchLibraryPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
        override fun fetchChanges(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
        override fun refreshAssetUrls(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
        override fun fetchRecentlyDeletedPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
        override fun fetchRecentlyDeletedIds(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
        override fun fetchAlbums(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
        override fun fetchAlbumAssets(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
        override fun fetchSmartAlbumPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
        override fun fetchCounts(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
        override fun downloadMedia(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = errJson("NOT_AUTHENTICATED", "AUTH_EXPIRED", "Not authenticated.")
    }

    @Test
    fun handshakeMismatchAndStrictUtf8Rejection() {
        val fake = FakeNativeTransport()
        fake.handshakeResponse = okJson(
            """{"abiMajor":2,"abiMinor":0,"dtoSchemaVersion":1,"maxDtoBytes":1048576,"maxSecretBytes":16384,"maxConcurrentOps":32,"compatible":false}""",
        )
        val mismatch = JniBridgeClient.create(
            config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
            store = InMemoryBridgeStore(),
            transport = fake,
            isMainThread = { false },
        )
        assertTrue(mismatch is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.ABI_MISMATCH, (mismatch as BridgeResult.Failure).error.code)

        // Invalid UTF-8 bytes from native fail closed with INVALID_UTF8
        fake.handshakeResponse = byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0xFD.toByte())
        val badUtf8 = JniBridgeClient.create(
            config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
            store = InMemoryBridgeStore(),
            transport = fake,
            isMainThread = { false },
        )
        assertTrue(badUtf8 is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.INVALID_UTF8, (badUtf8 as BridgeResult.Failure).error.code)
    }

    @Test
    fun idempotentCloseAndHandleLifetime() {
        val fake = FakeNativeTransport()
        val created = JniBridgeClient.create(
            config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
            store = InMemoryBridgeStore(),
            transport = fake,
            isMainThread = { false },
        )
        val client = (created as BridgeResult.Success).value
        assertEquals(42L, client.ownerHandle.ownerId)

        client.close()
        client.close()
        assertEquals(1, fake.closeCalls.get())

        val afterClose = client.getStatus()
        assertTrue(afterClose is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.HANDLE_CLOSED, (afterClose as BridgeResult.Failure).error.code)
    }

    @Test
    fun mainThreadBlockingIsRejectedFailClosed() {
        val fake = FakeNativeTransport()
        val res = JniBridgeClient.create(
            config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
            store = InMemoryBridgeStore(),
            transport = fake,
            isMainThread = { true },
        )
        assertTrue(res is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.MAIN_THREAD_BLOCKED, (res as BridgeResult.Failure).error.code)
    }

    @Test
    fun commitPointCancellationSurfacesCommittedAfterCancel() {
        val fake = FakeNativeTransport()
        fake.verifyHandler = { ownerId, _, _, _ ->
            okJson(
                """{"kind":"AUTHENTICATED","status":{"ownerId":$ownerId,"summary":{"state":"ACTIVE","region":"GLOBAL","generation":1,"hasAuthToken":true,"hasHsaTrust":true,"hasCloudKitPcs":true,"hasCkDatabaseEndpoint":true,"hasDriveEndpoint":false,"hasDocsEndpoint":false,"hasCalendarEndpoint":false,"hasContactsEndpoint":false,"hasPhotosUploadEndpoint":false},"authInProgress":false}}""",
                committed = true,
                cancelledAfterCommit = true,
            )
        }
        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = InMemoryBridgeStore(),
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        client.use {
            val attempt = AuthAttemptHandle(ownerId = 42L, attemptId = 7L, sessionGeneration = 0L)
            val result = it.verifySecondFactorBlocking(
                attempt = attempt,
                codeUtf8 = "123456".toByteArray(StandardCharsets.UTF_8),
                method = VerificationMethod.TrustedDevice,
            )
            assertTrue(result is BridgeResult.CommittedAfterCancel)
            val outcome = (result as BridgeResult.CommittedAfterCancel).value
            assertTrue(outcome is SignInOutcome.Authenticated)
        }
    }

    @Test
    fun crossOwnerAttemptAndArbitraryDownloadPathsAreRejectedBeforeJni() {
        val fake = FakeNativeTransport()
        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = InMemoryBridgeStore(),
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        client.use {
            val foreignAttempt = AuthAttemptHandle(ownerId = 999L, attemptId = 1L, sessionGeneration = 0L)
            val smsRes = it.requestSmsCodeBlocking(foreignAttempt, phoneId = 1)
            assertTrue(smsRes is BridgeResult.Failure)
            assertEquals(BridgeErrorCode.INVALID_HANDLE, (smsRes as BridgeResult.Failure).error.code)

            val handle = OpaqueMediaHandle(42L, 1L, 10L, MediaVariant.THUMBNAIL)
            for (badKey in listOf("", "..", "../escape", "a/b", "a\\b", "file.jpg")) {
                val dlRes = it.downloadMediaBlocking(
                    DownloadMediaRequest(
                        handle = handle,
                        sizeClass = MediaSizeClass.THUMBNAIL,
                        expectedKind = ExpectedMediaKind.PREVIEW_IMAGE,
                        artifactKey = badKey,
                    ),
                )
                assertTrue(dlRes is BridgeResult.Failure)
                assertEquals(BridgeErrorCode.POLICY_VIOLATION, (dlRes as BridgeResult.Failure).error.code)
            }
        }
    }

    @Test
    fun callbackReentrancyExceptionBoundaryAndSecretZeroization() {
        val fake = FakeNativeTransport()
        val store = InMemoryBridgeStore()
        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = store,
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        val reentrancyRejected = AtomicBoolean(false)
        store.onSaveHook = {
            val res = client.getStatus()
            if (res is BridgeResult.Failure && res.error.code == BridgeErrorCode.REENTRANCY_DENIED) {
                reentrancyRejected.set(true)
            }
        }

        val callback = fake.lastStoreCallback!!
        val dsidBytes = "9990001".toByteArray(StandardCharsets.UTF_8)
        val cookieBytes = "X-APPLE-WEBAUTH-TOKEN=secret".toByteArray(StandardCharsets.UTF_8)
        val cidBytes = "client-1".toByteArray(StandardCharsets.UTF_8)

        val saveStatus = callback.saveAtomicForAttempt(
            attemptId = 1L,
            regionCode = BridgeRegion.GLOBAL.wireCode,
            generation = 1L,
            dsidUtf8 = dsidBytes,
            cookieHeaderUtf8 = cookieBytes,
            clientIdUtf8 = cidBytes,
        )
        assertEquals(0, saveStatus)
        assertTrue(reentrancyRejected.get())
        // ALL THREE secret/identifier byte arrays passed into callback are zeroized in finally
        assertArrayEquals(ByteArray(dsidBytes.size), dsidBytes)
        assertArrayEquals(ByteArray(cookieBytes.size), cookieBytes)
        assertArrayEquals(ByteArray(cidBytes.size), cidBytes)

        // Legacy un-scoped saveAtomic in READY/active ALWAYS fails closed (WRITE_FAILED) and wipes all 3
        val legacyDsid = "9990001".toByteArray(StandardCharsets.UTF_8)
        val legacyCookie = "X-APPLE-WEBAUTH-TOKEN=legacy".toByteArray(StandardCharsets.UTF_8)
        val legacyCid = "client-legacy".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            BridgeStoreError.WRITE_FAILED.nativeStatusCode,
            callback.saveAtomic(BridgeRegion.GLOBAL.wireCode, 1L, legacyDsid, legacyCookie, legacyCid),
        )
        assertArrayEquals(ByteArray(legacyDsid.size), legacyDsid)
        assertArrayEquals(ByteArray(legacyCookie.size), legacyCookie)
        assertArrayEquals(ByteArray(legacyCid.size), legacyCid)

        // Invalid input path also zeroizes all three arrays
        val badDsid = "9990001".toByteArray(StandardCharsets.UTF_8)
        val badCookie = "X-APPLE-WEBAUTH-TOKEN=bad".toByteArray(StandardCharsets.UTF_8)
        val badCid = " invalid ".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            BridgeStoreError.WRITE_FAILED.nativeStatusCode,
            callback.saveAtomicForAttempt(1L, BridgeRegion.GLOBAL.wireCode, 1L, badDsid, badCookie, badCid),
        )
        assertArrayEquals(ByteArray(badDsid.size), badDsid)
        assertArrayEquals(ByteArray(badCookie.size), badCookie)
        assertArrayEquals(ByteArray(badCid.size), badCid)

        // Throwable inside saveAtomicForAttempt maps fail-closed to COMMIT_UNCERTAIN (3) and zeroes all three
        store.onSaveHook = null
        store.throwOnSave = true
        val exDsid = "9990002".toByteArray(StandardCharsets.UTF_8)
        val exCookie = "X-APPLE-WEBAUTH-TOKEN=secret2".toByteArray(StandardCharsets.UTF_8)
        val exCid = "client-2".toByteArray(StandardCharsets.UTF_8)
        val errStatus = callback.saveAtomicForAttempt(
            attemptId = 2L,
            regionCode = BridgeRegion.GLOBAL.wireCode,
            generation = 2L,
            dsidUtf8 = exDsid,
            cookieHeaderUtf8 = exCookie,
            clientIdUtf8 = exCid,
        )
        assertEquals(BridgeStoreError.COMMIT_UNCERTAIN.nativeStatusCode, errStatus)
        assertArrayEquals(ByteArray(exDsid.size), exDsid)
        assertArrayEquals(ByteArray(exCookie.size), exCookie)
        assertArrayEquals(ByteArray(exCid.size), exCid)

        // ZeroizableBytes.fromUtf8CharsAndWipe wipes caller CharArray and redacts toString
        val chars = charArrayOf('p', 'a', 's', 's', 'w', 'o', 'r', 'd')
        val secret = ZeroizableBytes.fromUtf8CharsAndWipe(chars)
        assertTrue(chars.all { it == '\u0000' })
        assertFalse(secret.toString().contains("password"))
        secret.close()
        assertTrue(secret.isClosed())

        client.close()
    }

    @Test
    fun clientIdStrictBoundariesAndLoadFrameEncoding() {
        val store = InMemoryBridgeStore()
        // Production default (first-APK no-restore policy): persisted record returns [0x02] READ_FAILED
        val prodAdapter = SessionStoreCallbackAdapter(store)
        // Non-production future codec adapter for verifying 0x01 framing & clientId rules
        val futureAdapter = SessionStoreCallbackAdapter(store, allowRestoreRecordFrame = true)

        val cid1 = "a"
        val cid64 = "Az09-_".repeat(10) + "Ab1_"
        val cid65 = cid64 + "x"
        assertEquals(64, cid64.length)
        assertEquals(65, cid65.length)

        // Exact length boundaries 1 and 64 accepted verbatim (no trim/normalization/case-change)
        assertFalse(SessionStoreCallbackAdapter.isValidSessionClientId(""))
        assertTrue(SessionStoreCallbackAdapter.isValidSessionClientId(cid1))
        assertTrue(SessionStoreCallbackAdapter.isValidSessionClientId(cid64))
        assertFalse(SessionStoreCallbackAdapter.isValidSessionClientId(cid65))

        // Empty store encodes [0x00] in both production and future modes
        assertArrayEquals(byteArrayOf(SessionStoreCallbackAdapter.LOAD_TAG_EMPTY), prodAdapter.load())
        assertArrayEquals(byteArrayOf(SessionStoreCallbackAdapter.LOAD_TAG_EMPTY), futureAdapter.load())

        // Save + load round-trip with exact 64-byte mixed-case clientId
        val save64 = futureAdapter.saveAtomicForAttempt(
            attemptId = 1L,
            regionCode = BridgeRegion.GLOBAL.wireCode,
            generation = 5L,
            dsidUtf8 = "9990001".toByteArray(StandardCharsets.UTF_8),
            cookieHeaderUtf8 = "X-APPLE-WEBAUTH-TOKEN=tok".toByteArray(StandardCharsets.UTF_8),
            clientIdUtf8 = cid64.toByteArray(StandardCharsets.UTF_8),
        )
        assertEquals(0, save64)
        // First-APK production adapter refuses to restore persisted record -> [0x02] READ_FAILED
        assertArrayEquals(byteArrayOf(SessionStoreCallbackAdapter.LOAD_TAG_ERROR), prodAdapter.load())
        // Future codec adapter encodes exact 0x01 record frame
        val frame64 = futureAdapter.load()
        assertEquals(SessionStoreCallbackAdapter.LOAD_TAG_RECORD, frame64[0])
        assertEquals(BridgeRegion.GLOBAL.wireCode.toByte(), frame64[1])
        val frameText = String(frame64, StandardCharsets.ISO_8859_1)
        assertTrue(frameText.contains(cid64))

        // Active refresh on matching generation (5) succeeds; mismatched generation (6) fails closed
        assertEquals(
            0,
            futureAdapter.saveActiveRefresh(
                expectedGeneration = 5L,
                regionCode = BridgeRegion.GLOBAL.wireCode,
                dsidUtf8 = "9990001".toByteArray(StandardCharsets.UTF_8),
                cookieHeaderUtf8 = "X-APPLE-WEBAUTH-TOKEN=rotated".toByteArray(StandardCharsets.UTF_8),
                clientIdUtf8 = cid64.toByteArray(StandardCharsets.UTF_8),
            ),
        )
        assertEquals(
            BridgeStoreError.WRITE_FAILED.nativeStatusCode,
            futureAdapter.saveActiveRefresh(
                expectedGeneration = 6L,
                regionCode = BridgeRegion.GLOBAL.wireCode,
                dsidUtf8 = "9990001".toByteArray(StandardCharsets.UTF_8),
                cookieHeaderUtf8 = "X-APPLE-WEBAUTH-TOKEN=rotated".toByteArray(StandardCharsets.UTF_8),
                clientIdUtf8 = cid64.toByteArray(StandardCharsets.UTF_8),
            ),
        )

        // Save + load with exact 1-byte clientId
        val save1 = futureAdapter.saveAtomicForAttempt(
            attemptId = 2L,
            regionCode = BridgeRegion.MAINLAND_CHINA.wireCode,
            generation = 1L,
            dsidUtf8 = "1".toByteArray(StandardCharsets.UTF_8),
            cookieHeaderUtf8 = "X-APPLE-WEBAUTH-TOKEN=t".toByteArray(StandardCharsets.UTF_8),
            clientIdUtf8 = cid1.toByteArray(StandardCharsets.UTF_8),
        )
        assertEquals(0, save1)
        val frame1 = futureAdapter.load()
        assertEquals(SessionStoreCallbackAdapter.LOAD_TAG_RECORD, frame1[0])
        assertEquals(BridgeRegion.MAINLAND_CHINA.wireCode.toByte(), frame1[1])

        // Invalid clientIds (0, 65, whitespace, punctuation, NUL, non-ASCII) fail closed
        val invalidClientIds = listOf(
            "",
            cid65,
            " abc",
            "abc ",
            "a b",
            "a.b",
            "a/b",
            "a\\b",
            "a:b",
            "a@b",
            "a+b",
            "a\u0000b",
            "a\rb",
            "a\nb",
            "clïent",
            "клиент",
        )
        for (bad in invalidClientIds) {
            assertFalse("must reject $bad", SessionStoreCallbackAdapter.isValidSessionClientId(bad))
            val status = prodAdapter.saveAtomicForAttempt(
                attemptId = 3L,
                regionCode = BridgeRegion.GLOBAL.wireCode,
                generation = 1L,
                dsidUtf8 = "9990001".toByteArray(StandardCharsets.UTF_8),
                cookieHeaderUtf8 = "X-APPLE-WEBAUTH-TOKEN=tok".toByteArray(StandardCharsets.UTF_8),
                clientIdUtf8 = bad.toByteArray(StandardCharsets.UTF_8),
            )
            assertEquals(BridgeStoreError.WRITE_FAILED.nativeStatusCode, status)
        }

        // Store returning a record with invalid clientId fails closed on load() with [0x02] (READ_FAILED)
        val corruptRecordStore = object : BridgeSessionStore {
            override fun saveAtomicForAttempt(attemptId: Long, record: BridgeStoredSessionRecord) =
                BridgeStoreResult.Success(Unit)
            override fun saveActiveRefresh(expectedGeneration: Long, record: BridgeStoredSessionRecord) =
                BridgeStoreResult.Success(Unit)
            override fun load() = BridgeStoreResult.Success(
                BridgeStoredSessionRecord(
                    region = BridgeRegion.GLOBAL,
                    dsid = ZeroizableBytes.copyOf("9990001".toByteArray(StandardCharsets.UTF_8)),
                    generation = 1L,
                    cookieHeader = ZeroizableBytes.copyOf("X-APPLE-WEBAUTH-TOKEN=t".toByteArray(StandardCharsets.UTF_8)),
                    clientId = " bad_id ",
                ),
            )
            override fun markCleanupPending() = BridgeStoreResult.Success(Unit)
            override fun completeCleanup() = BridgeStoreResult.Success(Unit)
            override fun isCleanupPending() = BridgeStoreResult.Success(false)
        }
        assertArrayEquals(
            byteArrayOf(SessionStoreCallbackAdapter.LOAD_TAG_ERROR),
            SessionStoreCallbackAdapter(corruptRecordStore, allowRestoreRecordFrame = true).load(),
        )
    }

    @Test
    fun reentrantCloseDoesNotMutateStateAndTeardownIsRetryable() {
        val fake = FakeNativeTransport()
        val store = InMemoryBridgeStore()
        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = store,
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        // 1. Reentrant close from inside SessionStore callback fails closed WITHOUT mutating state
        val reentrantCloseResult = AtomicBoolean(false)
        store.onSaveHook = {
            val res = client.closeBridge()
            if (res is BridgeResult.Failure && res.error.code == BridgeErrorCode.REENTRANCY_DENIED) {
                reentrantCloseResult.set(true)
            }
        }
        val cb = fake.lastStoreCallback!!
        assertEquals(
            0,
            cb.saveAtomicForAttempt(
                1L,
                BridgeRegion.GLOBAL.wireCode,
                1L,
                "9990001".toByteArray(StandardCharsets.UTF_8),
                "X-APPLE-WEBAUTH-TOKEN=tok".toByteArray(StandardCharsets.UTF_8),
                "client-1".toByteArray(StandardCharsets.UTF_8),
            ),
        )
        assertTrue(reentrantCloseResult.get())
        assertEquals(BridgeLifecycleState.OPEN, client.lifecycleState())
        assertEquals(0, fake.closeCalls.get())

        // 2. Transient native close failure transitions to CLOSING_RETRYABLE; retry succeeds
        val failOnce = AtomicBoolean(true)
        fake.closeHandler = {
            if (failOnce.compareAndSet(true, false)) {
                errJson("INTERNAL_PANIC", "UNKNOWN", "transient close error")
            } else {
                okJson("""{"done":true}""")
            }
        }
        val firstClose = client.closeBridge()
        assertTrue(firstClose is BridgeResult.Failure)
        assertEquals(BridgeLifecycleState.CLOSING_RETRYABLE, client.lifecycleState())
        assertTrue(client.getStatus() is BridgeResult.Failure)

        val retryClose = client.closeBridge()
        assertTrue(retryClose is BridgeResult.Success)
        assertEquals(BridgeLifecycleState.CLOSED, client.lifecycleState())
        assertEquals(2, fake.closeCalls.get())
    }

    @Test
    fun boundedAsyncAdmissionRejectsQueueFullBeforeSecretCopyAndWipesOnClose() {
        val fake = FakeNativeTransport()
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        fake.beginSignInHandler = { _, _, _, _, _ ->
            started.countDown()
            release.await(2, TimeUnit.SECONDS)
            errJson("CANCELLED", "CANCELLED", "cancelled")
        }

        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(
                    region = BridgeRegion.GLOBAL,
                    maxConcurrentOps = 1,
                    workerThreadCount = 1,
                ),
                store = InMemoryBridgeStore(),
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        val id1 = ZeroizableBytes.copyOf("u1@example.invalid".toByteArray(StandardCharsets.UTF_8))
        val pw1 = ZeroizableBytes.copyOf("secret-1".toByteArray(StandardCharsets.UTF_8))
        val id2 = ZeroizableBytes.copyOf("u2@example.invalid".toByteArray(StandardCharsets.UTF_8))
        val pw2 = ZeroizableBytes.copyOf("secret-2".toByteArray(StandardCharsets.UTF_8))

        val fut1 = client.beginSignInAsync(1L, id1, pw1)
        assertTrue(started.await(2, TimeUnit.SECONDS))

        // Queue is full (maxConcurrentOps = 1): second async call fails closed immediately with QUEUE_FULL
        val fut2 = client.beginSignInAsync(2L, id2, pw2)
        val res2 = fut2.get(2, TimeUnit.SECONDS)
        assertTrue(res2 is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.QUEUE_FULL, (res2 as BridgeResult.Failure).error.code)

        release.countDown()
        fut1.get(2, TimeUnit.SECONDS)
        id1.close()
        pw1.close()
        id2.close()
        pw2.close()
        client.closeBridge()
    }

    @Test
    fun cancellationTokenReuseIsRejectedAndRustDtoFixturesDecodeCleanly() {
        val fake = FakeNativeTransport()
        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = InMemoryBridgeStore(),
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        client.use {
            val token = BridgeCancellationToken()
            assertTrue(it.checkPrimaryZoneBlocking(token) is BridgeResult.Success)
            // Reusing the same token must fail closed with CONFLICT
            val reused = it.checkPrimaryZoneBlocking(token)
            assertTrue(reused is BridgeResult.Failure)
            assertEquals(BridgeErrorCode.CONFLICT, (reused as BridgeResult.Failure).error.code)
        }

        // Canonical Rust JSON fixture with `"hasCloudKitPcs"` decodes cleanly
        val canonicalStatus = okJson(
            """{"ownerId":1,"summary":{"state":"ACTIVE","region":"GLOBAL","generation":2,"hasAuthToken":true,"hasHsaTrust":true,"hasCloudKitPcs":true,"hasCkDatabaseEndpoint":true,"hasDriveEndpoint":false,"hasDocsEndpoint":false,"hasCalendarEndpoint":false,"hasContactsEndpoint":false,"hasPhotosUploadEndpoint":false},"authInProgress":false}""",
        )
        val parsedOk = StrictJsonCodec.decodeEnvelope(canonicalStatus, StrictJsonCodec::parseSessionStatus)
        assertTrue(parsedOk is BridgeResult.Success)
        assertTrue((parsedOk as BridgeResult.Success).value.summary.hasCloudKitPcs)

        // Regression lock: lowercase `"hasCloudkitPcs"` MUST fail decoding
        val wrongCaseStatus = okJson(
            """{"ownerId":1,"summary":{"state":"ACTIVE","region":"GLOBAL","generation":2,"hasAuthToken":true,"hasHsaTrust":true,"hasCloudkitPcs":true,"hasCkDatabaseEndpoint":true,"hasDriveEndpoint":false,"hasDocsEndpoint":false,"hasCalendarEndpoint":false,"hasContactsEndpoint":false,"hasPhotosUploadEndpoint":false},"authInProgress":false}""",
        )
        val parsedBad = StrictJsonCodec.decodeEnvelope(wrongCaseStatus, StrictJsonCodec::parseSessionStatus)
        assertTrue(parsedBad is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.PARSE, (parsedBad as BridgeResult.Failure).error.code)
    }

    @Test
    fun cancelledQueuedFutureNeverRunsSignInAndRunningFutureCancelPreservesCommittedResult() {
        val fake = FakeNativeTransport()
        val op1Started = CountDownLatch(1)
        val op1Release = CountDownLatch(1)
        val beginSignInCalls = AtomicInteger(0)
        fake.beginSignInHandler = { _, _, _, _, _ ->
            beginSignInCalls.incrementAndGet()
            op1Started.countDown()
            op1Release.await(2, TimeUnit.SECONDS)
            okJson(
                """{"kind":"AUTHENTICATED","status":{"ownerId":42,"summary":{"state":"ACTIVE","region":"GLOBAL","generation":1,"hasAuthToken":true,"hasHsaTrust":true,"hasCloudKitPcs":true,"hasCkDatabaseEndpoint":true,"hasDriveEndpoint":false,"hasDocsEndpoint":false,"hasCalendarEndpoint":false,"hasContactsEndpoint":false,"hasPhotosUploadEndpoint":false},"authInProgress":false}}""",
                committed = true,
                cancelledAfterCommit = true,
            )
        }

        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(
                    region = BridgeRegion.GLOBAL,
                    maxConcurrentOps = 2,
                    workerThreadCount = 1,
                ),
                store = InMemoryBridgeStore(),
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        val id1 = ZeroizableBytes.copyOf("u1@example.invalid".toByteArray(StandardCharsets.UTF_8))
        val pw1 = ZeroizableBytes.copyOf("secret-1".toByteArray(StandardCharsets.UTF_8))
        val id2 = ZeroizableBytes.copyOf("u2@example.invalid".toByteArray(StandardCharsets.UTF_8))
        val pw2 = ZeroizableBytes.copyOf("secret-2".toByteArray(StandardCharsets.UTF_8))

        // 1. Start op1 on the single worker thread
        val fut1 = client.beginSignInAsync(1L, id1, pw1)
        assertTrue(op1Started.await(2, TimeUnit.SECONDS))

        // 2. Enqueue op2 (sits in ArrayBlockingQueue behind op1), then cancel fut2 BEFORE it starts
        val fut2 = client.beginSignInAsync(2L, id2, pw2)
        assertTrue("Pre-start cancel must return true", fut2.cancel(true))
        assertTrue(fut2.isCancelled)
        val term2 = fut2.terminalOutcome()
        assertTrue(term2 is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.CANCELLED, (term2 as BridgeResult.Failure).error.code)

        // 3. Calling fut1.cancel(true) on ALREADY-RUNNING op1 signals cooperative cancel,
        //    returns false, and MUST NOT lose the irreversible CommittedAfterCancel outcome!
        assertFalse("Running cancel must return false to preserve committed outcome", fut1.cancel(true))
        op1Release.countDown()

        val res1 = fut1.get(2, TimeUnit.SECONDS)
        assertTrue("CommittedAfterCancel must not be lost", res1 is BridgeResult.CommittedAfterCancel)
        assertEquals(res1, fut1.terminalOutcome())

        // 4. Verify op2 NEVER ran beginSignIn!
        assertEquals(1, beginSignInCalls.get())

        id1.close()
        pw1.close()
        id2.close()
        pw2.close()
        client.closeBridge()
    }

    @Test
    fun asyncCallsFromStoreCallbackAreRejectedWithReentrancyDeniedAndUiThreadAsyncAllowed() {
        val fake = FakeNativeTransport()
        val store = InMemoryBridgeStore()
        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = store,
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        val beginSignInCalled = AtomicBoolean(false)
        fake.beginSignInHandler = { _, _, _, _, _ ->
            beginSignInCalled.set(true)
            errJson("UNKNOWN", "UNKNOWN", "should not run")
        }

        val beginDenied = AtomicBoolean(false)
        val smsDenied = AtomicBoolean(false)
        val verifyDenied = AtomicBoolean(false)

        store.onSaveHook = {
            val id = ZeroizableBytes.copyOf("u@example.invalid".toByteArray(StandardCharsets.UTF_8))
            val pw = ZeroizableBytes.copyOf("pw".toByteArray(StandardCharsets.UTF_8))
            val code = ZeroizableBytes.copyOf("123456".toByteArray(StandardCharsets.UTF_8))
            val attempt = AuthAttemptHandle(42L, 1L, 0L)
            try {
                val r1 = client.beginSignInAsync(1L, id, pw).get(1, TimeUnit.SECONDS)
                if (r1 is BridgeResult.Failure && r1.error.code == BridgeErrorCode.REENTRANCY_DENIED) {
                    beginDenied.set(true)
                }
                val r2 = client.requestSmsCodeAsync(attempt, 1).get(1, TimeUnit.SECONDS)
                if (r2 is BridgeResult.Failure && r2.error.code == BridgeErrorCode.REENTRANCY_DENIED) {
                    smsDenied.set(true)
                }
                val r3 = client.verifySecondFactorAsync(
                    attempt,
                    code,
                    VerificationMethod.TrustedDevice,
                ).get(1, TimeUnit.SECONDS)
                if (r3 is BridgeResult.Failure && r3.error.code == BridgeErrorCode.REENTRANCY_DENIED) {
                    verifyDenied.set(true)
                }
            } finally {
                id.close()
                pw.close()
                code.close()
            }
        }

        val cb = fake.lastStoreCallback!!
        assertEquals(
            0,
            cb.saveAtomicForAttempt(
                1L,
                BridgeRegion.GLOBAL.wireCode,
                1L,
                "9990001".toByteArray(StandardCharsets.UTF_8),
                "X-APPLE-WEBAUTH-TOKEN=tok".toByteArray(StandardCharsets.UTF_8),
                "client-1".toByteArray(StandardCharsets.UTF_8),
            ),
        )
        assertTrue(beginDenied.get())
        assertTrue(smsDenied.get())
        assertTrue(verifyDenied.get())
        assertFalse(beginSignInCalled.get())
        client.closeBridge()

        // Async calls initiated on the UI/main thread MUST remain allowed (worker runs off-UI)
        val callerThread = Thread.currentThread()
        val uiClient = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = InMemoryBridgeStore(),
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value
        // Re-create with a detector that flags ONLY callerThread as UI thread (after create)
        uiClient.closeBridge()

        val createPhase = AtomicBoolean(true)
        val uiTestClient = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = InMemoryBridgeStore(),
                transport = fake,
                isMainThread = { !createPhase.get() && Thread.currentThread() === callerThread },
            ) as BridgeResult.Success
        ).value
        createPhase.set(false)

        // Blocking call on UI thread is rejected
        val syncOnUi = uiTestClient.getStatus()
        assertTrue(syncOnUi is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.MAIN_THREAD_BLOCKED, (syncOnUi as BridgeResult.Failure).error.code)

        // Async call on UI thread is ALLOWED and executes on the background worker
        val asyncOnUi = uiTestClient.requestSmsCodeAsync(AuthAttemptHandle(42L, 1L, 0L), 1)
            .get(2, TimeUnit.SECONDS)
        assertTrue(asyncOnUi is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.STALE_ATTEMPT, (asyncOnUi as BridgeResult.Failure).error.code)

        createPhase.set(true)
        uiTestClient.closeBridge()
    }

    @Test
    fun sharedCrossLanguageRustFixturesDecodeCleanlyInKotlin() {
        val fixtureFile = File("../../docs/protocol/jni/fixtures/rust_to_kotlin_envelopes.json")
        if (!fixtureFile.exists()) return
        val root = StrictJsonCodec.decodeStrictUtf8Object(fixtureFile.readBytes()).getOrThrow()

        fun fixtureBytes(key: String): ByteArray {
            @Suppress("UNCHECKED_CAST")
            val obj = root[key] as Map<String, Any?>
            return StrictJsonCodec.encodeObject(obj)!!
        }

        val hs = StrictJsonCodec.decodeEnvelope(fixtureBytes("handshakeOk"), StrictJsonCodec::parseHandshake)
        assertTrue(hs is BridgeResult.Success && hs.value.compatible)

        val status = StrictJsonCodec.decodeEnvelope(
            fixtureBytes("sessionStatusActive"),
            StrictJsonCodec::parseSessionStatus,
        )
        assertTrue(status is BridgeResult.Success && status.value.summary.hasCloudKitPcs && status.value.summary.hasDriveEndpoint)

        val twoFa = StrictJsonCodec.decodeEnvelope(
            fixtureBytes("signInTwoFactorRequired"),
            StrictJsonCodec::parseSignInOutcome,
        )
        assertTrue(twoFa is BridgeResult.Success && twoFa.value is SignInOutcome.SecondFactorRequired)

        val rec = StrictJsonCodec.decodeEnvelope(
            fixtureBytes("signInRecoveryRequired"),
            StrictJsonCodec::parseSignInOutcome,
        )
        assertTrue(rec is BridgeResult.Success && rec.value is SignInOutcome.RecoveryRequired)

        val page = StrictJsonCodec.decodeEnvelope(
            fixtureBytes("photoPageWithOpaqueHandle"),
            StrictJsonCodec::parsePhotoPage,
        )
        assertTrue(page is BridgeResult.Success && page.value.photos.size == 1)

        val err = StrictJsonCodec.decodeEnvelope(fixtureBytes("rateLimitedError")) { Unit }
        assertTrue(err is BridgeResult.Failure && err.error.code == BridgeErrorCode.RATE_LIMITED && err.error.retryAfterSecs == 60L)
    }

    @Test
    fun beginSignInRejectsNonPositiveStoreAttemptIdAndForwardsAuthoritativeId() {
        val fake = FakeNativeTransport()
        val nativeCalled = AtomicBoolean(false)
        var capturedRequestJson = ""
        fake.beginSignInHandler = { _, _, reqJson, _, _ ->
            nativeCalled.set(true)
            capturedRequestJson = String(reqJson, StandardCharsets.UTF_8)
            errJson("CANCELLED", "CANCELLED", "synthetic")
        }

        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = InMemoryBridgeStore(),
                transport = fake,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        val id = ZeroizableBytes.copyOf("u@example.invalid".toByteArray(StandardCharsets.UTF_8))
        val pw = ZeroizableBytes.copyOf("pw".toByteArray(StandardCharsets.UTF_8))
        try {
            // Non-positive storeAttemptId (0 and -1) rejected BEFORE native call
            for (badId in listOf(0L, -1L)) {
                val resAsync = client.beginSignInAsync(badId, id, pw).get(2, TimeUnit.SECONDS)
                assertTrue(resAsync is BridgeResult.Failure)
                assertEquals(BridgeErrorCode.INVALID_REQUEST, (resAsync as BridgeResult.Failure).error.code)
            }
            assertFalse("Native must not be called for non-positive storeAttemptId", nativeCalled.get())

            // Positive authoritative ID from coordinator.authorizeSignInAttempt() is forwarded verbatim
            client.beginSignInAsync(777L, id, pw).get(2, TimeUnit.SECONDS)
            assertTrue(nativeCalled.get())
            assertTrue(
                "Expected storeAttemptId:777 in $capturedRequestJson",
                capturedRequestJson.contains("\"storeAttemptId\":777"),
            )
        } finally {
            id.close()
            pw.close()
            client.closeBridge()
        }
    }

    @Test
    fun staticSourceBoundaryAuditHasNoLogsOrUniFfi() {
        val mainDir = File("src/main/java/app/acloudroid/suite/jnibridge")
        if (!mainDir.exists()) return
        val forbidden = listOf(
            "android.util.Log",
            "println(",
            "System.out",
            "System.err",
            "printStackTrace(",
            "uniffi",
        )
        mainDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { file ->
            val content = file.readText(StandardCharsets.UTF_8)
            for (marker in forbidden) {
                assertFalse("${file.name} must not contain $marker", content.contains(marker))
            }
        }
    }

    companion object {
        private fun okJson(
            dataJson: String,
            committed: Boolean = false,
            cancelledAfterCommit: Boolean = false,
        ): ByteArray =
            """{"schemaVersion":1,"ok":true,"committed":$committed,"cancelledAfterCommit":$cancelledAfterCommit,"data":$dataJson}"""
                .toByteArray(StandardCharsets.UTF_8)

        private fun errJson(code: String, protocolCode: String, message: String): ByteArray =
            """{"schemaVersion":1,"ok":false,"committed":false,"cancelledAfterCommit":false,"error":{"code":"$code","protocolCode":"$protocolCode","message":"$message","shouldRefreshMediaHandles":false,"shouldResetCursor":false,"isRetryable":false}}"""
                .toByteArray(StandardCharsets.UTF_8)
    }
}
