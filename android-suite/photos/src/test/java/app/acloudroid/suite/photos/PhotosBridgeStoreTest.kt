package app.acloudroid.suite.photos

import app.acloudroid.suite.jnibridge.*
import app.acloudroid.suite.photos.data.PhotosBridgeStore
import app.acloudroid.suite.securestorage.integration.SessionStoreNativeCallback
import org.junit.Assert.*
import org.junit.Test

/** Cross-module boundary tests: no device, data files, network, or retained store credentials. */
class PhotosBridgeStoreTest {
    private class Boundary : SessionStoreNativeCallback {
        var calls = 0
        var attempt = -1L
        var refresh = false
        var result = 0
        var throwOnWrite = false
        var retained = emptyList<ByteArray>()
        var frame = byteArrayOf(0)
        override fun saveAtomicForAttempt(attemptId: Long, regionCode: Int, generation: Long,
                                          dsid: ByteArray, cookieHeader: ByteArray, clientId: ByteArray): Int {
            attempt = attemptId
            return write(dsid, cookieHeader, clientId)
        }
        override fun saveAtomicActiveRefresh(regionCode: Int, generation: Long, dsid: ByteArray,
                                             cookieHeader: ByteArray, clientId: ByteArray): Int {
            refresh = true
            return write(dsid, cookieHeader, clientId)
        }
        private fun write(d: ByteArray, c: ByteArray, id: ByteArray): Int {
            calls++
            retained = listOf(d,c,id)
            if (throwOnWrite) error("test failure")
            return result
        }
        override fun saveAtomic(regionCode: Int, generation: Long, dsid: ByteArray, cookieHeader: ByteArray,
                                clientId: ByteArray): Int = error("Unscoped saves must be unreachable")
        override fun load() = frame
        override fun markCleanupPending() = result
        override fun completeCleanup() = result
        override fun isCleanupPending() = result
    }

    private fun record(client: String = "demo") = BridgeStoredSessionRecord(BridgeRegion.GLOBAL,
        ZeroizableBytes.copyOf(byteArrayOf(49)), 2L, ZeroizableBytes.copyOf(byteArrayOf(97)), client)

    @Test fun initialIsAttemptBoundRefreshIsGenerationBoundAndAllBorrowedArraysAreWiped() {
        val boundary = Boundary()
        val store = PhotosBridgeStore(boundary)
        record().use { r ->
            assertEquals(BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED),store.saveAtomicForAttempt(0,r))
            assertEquals(BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED),store.saveActiveRefresh(1,r))
            assertEquals(0,boundary.calls)
            assertEquals(BridgeStoreResult.Success(Unit),store.saveAtomicForAttempt(238,r))
            assertEquals(238L,boundary.attempt)
            assertTrue(boundary.retained.all { bytes -> bytes.all { it == 0.toByte() } })
            assertEquals(BridgeStoreResult.Success(Unit),store.saveActiveRefresh(2,r))
            assertTrue(boundary.refresh)
            boundary.throwOnWrite = true
            assertEquals(BridgeStoreResult.Failure(BridgeStoreError.COMMIT_UNCERTAIN),store.saveAtomicForAttempt(239,r))
            assertTrue(boundary.retained.all { bytes -> bytes.all { it == 0.toByte() } })
        }
        record("bad id").use { r ->
            assertEquals(BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED),store.saveAtomicForAttempt(240,r))
        }
        assertEquals(3,boundary.calls)
    }

    @Test fun malformedCleanupAndLoadResultsNeverRestoreOrOpenTheGate() {
        val boundary = Boundary()
        val store = PhotosBridgeStore(boundary)
        assertEquals(BridgeStoreResult.Success(null),store.load())
        for (frame in listOf(byteArrayOf(),byteArrayOf(0,2),byteArrayOf(1,38),byteArrayOf(2))) {
            boundary.frame = frame
            assertEquals(BridgeStoreResult.Failure(BridgeStoreError.READ_FAILED),store.load())
            assertTrue(frame.all { it == 0.toByte() })
        }
        boundary.result = 99
        assertEquals(BridgeStoreResult.Failure(BridgeStoreError.READ_FAILED),store.isCleanupPending())
        assertEquals(BridgeStoreResult.Failure(BridgeStoreError.CLEANUP_FAILED),store.completeCleanup())
        assertEquals(BridgeStoreResult.Failure(BridgeStoreError.CLEANUP_FAILED),store.markCleanupPending())
        record().use { r ->
            assertEquals(BridgeStoreResult.Failure(BridgeStoreError.COMMIT_UNCERTAIN),store.saveAtomicForAttempt(3,r))
        }
    }
}
