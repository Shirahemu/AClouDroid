package app.acloudroid.suite.jnibridge

import app.acloudroid.suite.jnibridge.BridgeSessionStore
import app.acloudroid.suite.jnibridge.BridgeStoreError
import app.acloudroid.suite.jnibridge.BridgeStoreResult
import app.acloudroid.suite.jnibridge.BridgeStoredSessionRecord
import app.acloudroid.suite.securestorage.integration.NativeCallbackStatus as S
import app.acloudroid.suite.securestorage.integration.SessionStoreNativeCallback

/** Per-owner Photos adapter. No unscoped save or restoration of persisted cookies. */
class KeystoreBridgeStore(private val secure: SessionStoreNativeCallback) : BridgeSessionStore {
    override fun saveAtomicForAttempt(attemptId: Long, record: BridgeStoredSessionRecord): BridgeStoreResult<Unit> {
        if (attemptId <= 0) return BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED)
        return write(record) { d, c, id ->
            secure.saveAtomicForAttempt(attemptId, record.region.wireCode, record.generation, d, c, id)
        }
    }

    override fun saveActiveRefresh(expectedGeneration: Long, record: BridgeStoredSessionRecord): BridgeStoreResult<Unit> {
        if (expectedGeneration != record.generation) return BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED)
        return write(record) { d, c, id ->
            secure.saveAtomicActiveRefresh(record.region.wireCode, expectedGeneration, d, c, id)
        }
    }

    private fun write(record: BridgeStoredSessionRecord, fn: (ByteArray, ByteArray, ByteArray) -> Int): BridgeStoreResult<Unit> {
        if (record.generation < 1 || !validClientId(record.clientId)) {
            return BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED)
        }
        return try {
            record.dsid.useCopy { d -> record.cookieHeader.useCopy { c ->
                val id = record.clientId.toByteArray(Charsets.US_ASCII)
                try {
                    when (fn(d, c, id)) {
                        S.OK -> BridgeStoreResult.Success(Unit)
                        S.WRITE_FAILED -> BridgeStoreResult.Failure(BridgeStoreError.WRITE_FAILED)
                        S.CLEANUP_FAILED -> BridgeStoreResult.Failure(BridgeStoreError.CLEANUP_FAILED)
                        else -> BridgeStoreResult.Failure(BridgeStoreError.COMMIT_UNCERTAIN)
                    }
                } finally { id.fill(0) }
            } }
        } catch (_: Throwable) { BridgeStoreResult.Failure(BridgeStoreError.COMMIT_UNCERTAIN) }
    }

    private fun validClientId(s: String): Boolean = s.length in 1..64 && s.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }

    override fun load(): BridgeStoreResult<BridgeStoredSessionRecord?> = try {
        val frame = secure.load()
        try {
            if (frame.size == 1 && frame[0] == S.LOAD_TAG_NONE) BridgeStoreResult.Success(null)
            else BridgeStoreResult.Failure(BridgeStoreError.READ_FAILED)
        } finally { frame.fill(0) }
    } catch (_: Throwable) { BridgeStoreResult.Failure(BridgeStoreError.READ_FAILED) }

    override fun markCleanupPending() = cleanup { secure.markCleanupPending() }
    override fun completeCleanup() = cleanup { secure.completeCleanup() }
    private fun cleanup(call: () -> Int): BridgeStoreResult<Unit> = try {
        if (call() == S.OK) BridgeStoreResult.Success(Unit) else BridgeStoreResult.Failure(BridgeStoreError.CLEANUP_FAILED)
    } catch (_: Throwable) { BridgeStoreResult.Failure(BridgeStoreError.CLEANUP_FAILED) }

    override fun isCleanupPending(): BridgeStoreResult<Boolean> = try {
        when (secure.isCleanupPending()) {
            S.CLEANUP_NOT_PENDING -> BridgeStoreResult.Success(false)
            S.CLEANUP_IS_PENDING -> BridgeStoreResult.Success(true)
            else -> BridgeStoreResult.Failure(BridgeStoreError.READ_FAILED)
        }
    } catch (_: Throwable) { BridgeStoreResult.Failure(BridgeStoreError.READ_FAILED) }
}
