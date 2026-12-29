package app.acloudroid.suite.jnibridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Reproducible end-to-end host JVM JNI test exercising the REAL compiled Rust `icloud_jni`
 * `cdylib` (`libicloud_jni.dylib` / `libicloud_jni.so`) with `-Xcheck:jni`, synthetic
 * in-memory store, zero network calls, zero secrets, and zero Android runtime dependencies.
 *
 * Scope note: uses a synthetic in-memory `BridgeSessionStore`; does NOT prove live wiring
 * with the real Secure `SessionStorageCoordinator` or Android ART.
 *
 * Run via:
 *   cargo build --manifest-path rust-core/Cargo.toml -p icloud-jni --offline
 *   ./gradlew -p android-suite --no-daemon :jni-bridge:testDebugUnitTest \
 *     -Pacloudroid.jni.hostLibDir="$(pwd)/rust-core/target/debug" \
 *     --tests "app.acloudroid.suite.jnibridge.HostJniSmokeTest"
 */
class HostJniSmokeTest {
    private class SyntheticHostStore(
        initialCleanupPending: Boolean = true,
    ) : BridgeSessionStore {
        private val cleanupPending = AtomicBoolean(initialCleanupPending)
        val isCleanupPendingCalls = AtomicInteger(0)
        val completeCleanupCalls = AtomicInteger(0)
        var onCompleteCleanup: (() -> Unit)? = null

        override fun saveAtomicForAttempt(
            attemptId: Long,
            record: BridgeStoredSessionRecord,
        ): BridgeStoreResult<Unit> = BridgeStoreResult.Success(Unit)

        override fun saveActiveRefresh(
            expectedGeneration: Long,
            record: BridgeStoredSessionRecord,
        ): BridgeStoreResult<Unit> = BridgeStoreResult.Success(Unit)

        override fun load(): BridgeStoreResult<BridgeStoredSessionRecord?> =
            BridgeStoreResult.Success(null)

        override fun markCleanupPending(): BridgeStoreResult<Unit> {
            cleanupPending.set(true)
            return BridgeStoreResult.Success(Unit)
        }

        override fun completeCleanup(): BridgeStoreResult<Unit> {
            completeCleanupCalls.incrementAndGet()
            onCompleteCleanup?.invoke()
            cleanupPending.set(false)
            return BridgeStoreResult.Success(Unit)
        }

        override fun isCleanupPending(): BridgeStoreResult<Boolean> {
            isCleanupPendingCalls.incrementAndGet()
            return BridgeStoreResult.Success(cleanupPending.get())
        }
    }

    @Test
    fun realCdylibHandshakeCreateStatusCleanupReentryAndCloseUnderCheckJni() {
        val required = System.getProperty("acloudroid.jni.requireHostTest") == "true"
        assumeTrue(
            "Host JNI cdylib smoke test skipped unless -Pacloudroid.jni.hostLibDir is set",
            required,
        )

        val transport = JniNativeTransport()

        // 1. Real native ABI handshake: incompatible major MUST fail closed with ABI_MISMATCH
        val badHandshakeReq = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "expectedAbiMajor" to (BridgeConstants.JNI_ABI_MAJOR + 1),
                "expectedAbiMinor" to 0,
                "expectedDtoSchemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
            ),
        )!!
        val badHandshakeRes = StrictJsonCodec.decodeEnvelope(
            transport.handshake(badHandshakeReq),
            StrictJsonCodec::parseHandshake,
        )
        assertTrue(badHandshakeRes is BridgeResult.Failure)
        assertEquals(
            BridgeErrorCode.ABI_MISMATCH,
            (badHandshakeRes as BridgeResult.Failure).error.code,
        )

        // 2. Real create() -> nativeHandshake + nativeCreateBridge (allocates GlobalRef + StoreWorker
        //    and invokes real reverse JNI callback `isCleanupPending()` returning `1` -> CLEANUP_PENDING)
        val store = SyntheticHostStore(initialCleanupPending = true)
        val created = JniBridgeClient.create(
            config = JniBridgeConfig(
                region = BridgeRegion.GLOBAL,
                maxConcurrentOps = 8,
                maxMediaHandles = 64,
                workerThreadCount = 2,
            ),
            store = store,
            transport = transport,
            isMainThread = { false },
        )
        assertTrue("Expected real cdylib create() to succeed, got $created", created is BridgeResult.Success)
        val client = (created as BridgeResult.Success).value

        assertEquals(BridgeConstants.JNI_ABI_MAJOR, client.handshake.abiMajor)
        assertEquals(BridgeConstants.JNI_ABI_MINOR, client.handshake.abiMinor)
        assertEquals(BridgeConstants.DTO_SCHEMA_VERSION, client.handshake.dtoSchemaVersion)
        assertEquals(BridgeConstants.MAX_DTO_JSON_BYTES, client.handshake.maxDtoBytes)
        assertTrue(client.ownerHandle.ownerId > 0L)
        assertTrue("createBridge must query isCleanupPending over real JNI", store.isCleanupPendingCalls.get() >= 1)

        // 3. Real nativeGetStatus -> verifies exact Rust JSON DTO decoding (including `hasCloudKitPcs`)
        val rawStatusBytes = transport.getStatus(client.ownerHandle.ownerId)
        val rawStatusText = String(rawStatusBytes, StandardCharsets.UTF_8)
        assertTrue("Rust must emit canonical hasCloudKitPcs", rawStatusText.contains("\"hasCloudKitPcs\":false"))
        assertFalse("Rust must not emit legacy hasCloudkitPcs", rawStatusText.contains("\"hasCloudkitPcs\""))

        val statusRes = client.getStatus()
        assertTrue("Expected getStatus() success, got $statusRes", statusRes is BridgeResult.Success)
        val status = (statusRes as BridgeResult.Success).value
        assertEquals(client.ownerHandle.ownerId, status.ownerId)
        assertEquals(SessionStateKind.CLEANUP_PENDING, status.summary.state)
        assertEquals(BridgeRegion.GLOBAL, status.summary.region)
        assertEquals(0L, status.summary.generation)
        assertFalse(status.summary.hasCloudKitPcs)
        assertFalse(status.authInProgress)

        // 4. Real nativeCancelSignIn -> succeeds idempotently
        assertTrue(client.cancelSignIn() is BridgeResult.Success)

        // 5. Real nativeRetryCleanup -> exercises real Rust -> Kotlin JNI callback `completeCleanup()`
        //    on StoreWorker, proves reentrant getStatus()/closeBridge() fail closed, and transitions
        //    CLEANUP_PENDING -> LOGGED_OUT.
        val reentryStatusDenied = AtomicBoolean(false)
        val reentryCloseDenied = AtomicBoolean(false)
        store.onCompleteCleanup = {
            val s = client.getStatus()
            if (s is BridgeResult.Failure && s.error.code == BridgeErrorCode.REENTRANCY_DENIED) {
                reentryStatusDenied.set(true)
            }
            val c = client.closeBridge()
            if (c is BridgeResult.Failure && c.error.code == BridgeErrorCode.REENTRANCY_DENIED) {
                reentryCloseDenied.set(true)
            }
        }
        val cleanupRes = client.retryCleanup()
        assertTrue("Expected retryCleanup() success, got $cleanupRes", cleanupRes is BridgeResult.Success)
        val postCleanupStatus = (cleanupRes as BridgeResult.Success).value
        assertEquals(SessionStateKind.LOGGED_OUT, postCleanupStatus.summary.state)
        assertEquals(1, store.completeCleanupCalls.get())
        assertTrue("Reentrant getStatus inside JNI callback must fail closed", reentryStatusDenied.get())
        assertTrue("Reentrant closeBridge inside JNI callback must fail closed", reentryCloseDenied.get())
        assertEquals(BridgeLifecycleState.OPEN, client.lifecycleState())

        // 6. Real nativeCloseBridge -> idempotent close + GlobalRef/worker teardown + use-after-close
        val close1 = client.closeBridge()
        assertTrue("Expected closeBridge() success, got $close1", close1 is BridgeResult.Success)
        assertEquals(BridgeLifecycleState.CLOSED, client.lifecycleState())

        val close2 = client.closeBridge()
        assertTrue("Expected idempotent second closeBridge() success", close2 is BridgeResult.Success)

        val afterClose = client.getStatus()
        assertTrue(afterClose is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.HANDLE_CLOSED, (afterClose as BridgeResult.Failure).error.code)
    }

    @Test
    fun realCdylibBlockedCallbackCloseTimesOutTruthfullyAndRetriesCleanlyUnderCheckJni() {
        val required = System.getProperty("acloudroid.jni.requireHostTest") == "true"
        assumeTrue(
            "Host JNI cdylib smoke test skipped unless -Pacloudroid.jni.hostLibDir is set",
            required,
        )

        val transport = JniNativeTransport()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val store = SyntheticHostStore(initialCleanupPending = true)
        store.onCompleteCleanup = {
            entered.countDown()
            release.await(10, TimeUnit.SECONDS)
        }

        val client = (
            JniBridgeClient.create(
                config = JniBridgeConfig(region = BridgeRegion.GLOBAL),
                store = store,
                transport = transport,
                isMainThread = { false },
            ) as BridgeResult.Success
        ).value

        // T1 blocks inside real nativeRetryCleanup -> SessionStoreNativeCallback.completeCleanup()
        val cleanupOutcome = AtomicReference<BridgeResult<SessionStatus>?>(null)
        val t1 = Thread {
            cleanupOutcome.set(client.retryCleanup())
        }
        t1.start()
        assertTrue("Expected real JNI completeCleanup callback to enter", entered.await(3, TimeUnit.SECONDS))

        // T2 calls closeBridge() while T1 holds session_transition_lock:
        // MUST NOT deadlock, MUST return TIMEOUT (retryable), and MUST keep state CLOSING_RETRYABLE
        val closeTimeout = client.closeBridge()
        assertTrue("Expected bounded TIMEOUT on blocked callback, got $closeTimeout", closeTimeout is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.TIMEOUT, (closeTimeout as BridgeResult.Failure).error.code)
        assertTrue(closeTimeout.error.isRetryable)
        assertEquals(BridgeLifecycleState.CLOSING_RETRYABLE, client.lifecycleState())

        // Normal calls while quarantined/closing fail closed with HANDLE_CLOSED
        val duringCloseStatus = client.getStatus()
        assertTrue(duringCloseStatus is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.HANDLE_CLOSED, (duringCloseStatus as BridgeResult.Failure).error.code)

        // Unblock T1 -> late completion must NOT publish a post-close commit
        release.countDown()
        t1.join(5_000)
        val lateResult = cleanupOutcome.get()
        assertTrue("Late retryCleanup must fail closed after close, got $lateResult", lateResult is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.HANDLE_CLOSED, (lateResult as BridgeResult.Failure).error.code)

        // Retry closeBridge() now drains cleanly and reaches CLOSED
        val retryClose = client.closeBridge()
        assertTrue("Retry closeBridge must succeed after drain, got $retryClose", retryClose is BridgeResult.Success)
        assertEquals(BridgeLifecycleState.CLOSED, client.lifecycleState())
    }
}
