package app.acloudroid.suite.jnibridge

import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Cooperative cancellation token bound to an in-flight bridge operation.
 *
 * Calling [cancel] signals Rust's `nativeCancelOperation(ownerId, opId)` idempotently.
 * Cancellation before the commit-point aborts the operation (`CANCELLED`), whereas
 * cancellation after an irreversible commit surfaces [BridgeResult.CommittedAfterCancel].
 */
class BridgeCancellationToken {
    private val cancelled = AtomicBoolean(false)
    @Volatile
    private var onCancelHook: (() -> Unit)? = null

    fun isCancelled(): Boolean = cancelled.get()

    fun cancel() {
        if (cancelled.compareAndSet(false, true)) {
            onCancelHook?.invoke()
        }
    }

    internal fun bind(hook: () -> Unit) {
        onCancelHook = hook
        if (cancelled.get()) {
            hook()
        }
    }

    internal fun unbind() {
        onCancelHook = null
    }
}

/**
 * Configuration for creating a [JniBridgeClient].
 *
 * [stagedMediaRoot] is configured ONLY by the trusted platform/host layer (never supplied
 * per-download by UI) and verified on the Rust side with no-follow symlink checks.
 */
data class JniBridgeConfig(
    val region: BridgeRegion,
    val maxConcurrentOps: Int = BridgeConstants.DEFAULT_MAX_CONCURRENT_OPS,
    val maxMediaHandles: Int = BridgeConstants.DEFAULT_MAX_MEDIA_HANDLES,
    val stagedMediaRoot: String? = null,
    val workerThreadCount: Int = 4,
)

internal object DefaultMainThreadDetector {
    fun isMainThread(): Boolean = try {
        val looperClass = Class.forName("android.os.Looper")
        val getMain = looperClass.getMethod("getMainLooper")
        val mainLooper = getMain.invoke(null) ?: return false
        val getThread = looperClass.getMethod("getThread")
        val mainThread = getThread.invoke(mainLooper) as? Thread ?: return false
        Thread.currentThread() === mainThread
    } catch (_: Throwable) {
        false
    }
}

/**
 * Typed, lifecycle-bound Kotlin wrapper over the Rust `icloud-jni` `cdylib`.
 *
 * Guarantees:
 * - Performs explicit ABI & DTO schema handshake before creating a bridge handle.
 * - Rejects synchronous calls from the Android UI/main thread ([BridgeErrorCode.MAIN_THREAD_BLOCKED])
 *   and reentrant calls from inside `SessionStore` callbacks ([BridgeErrorCode.REENTRANCY_DENIED]).
 * - Provides async dispatch onto a dedicated bounded daemon worker pool so UI threads never block.
 * - Passes secrets (`appleId`, `password`, 2FA `code`) strictly as separate bounded `ByteArray`s
 *   and performs best-effort zeroization in `finally` blocks.
 * - Enforces owner/generation/attempt handle binding and idempotent [close].
 * - Preserves exact pre-commit vs post-commit cancellation semantics ([BridgeResult.CommittedAfterCancel]).
 */
class JniBridgeClient private constructor(
    val ownerHandle: BridgeOwnerHandle,
    val region: BridgeRegion,
    val handshake: AbiHandshakeResult,
    private val transport: NativeBridgeTransport,
    private val workerPool: ExecutorService,
    private val isMainThread: () -> Boolean,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)
    private val nextOpId = AtomicLong(1L)

    fun isClosed(): Boolean = closed.get()

    /**
     * Idempotent teardown: closes the Rust bridge handle (cancelling in-flight operations,
     * clearing handle tables, shutting down Tokio & `StoreWorker`, and releasing JNI global refs)
     * and shuts down the Kotlin blocking worker pool.
     */
    override fun close() {
        if (!closed.compareAndSet(false, true)) {
            return
        }
        try {
            if (!CallbackReentrancyState.isInCallback()) {
                transport.closeBridge(ownerHandle.ownerId)
            }
        } catch (_: Throwable) {
            // Best-effort fail-closed teardown without leaking exceptions.
        } finally {
            workerPool.shutdown()
            try {
                if (!workerPool.awaitTermination(2, TimeUnit.SECONDS)) {
                    workerPool.shutdownNow()
                }
            } catch (_: InterruptedException) {
                workerPool.shutdownNow()
                Thread.currentThread().interrupt()
            }
        }
    }

    fun getStatus(): BridgeResult<SessionStatus> = executeGuardlessSync {
        val raw = transport.getStatus(ownerHandle.ownerId)
        StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseSessionStatus)
    }

    fun cancelSignIn(): BridgeResult<Unit> = executeGuardlessSync {
        val raw = transport.cancelSignIn(ownerHandle.ownerId)
        StrictJsonCodec.decodeEnvelope(raw) { Unit }
    }

    fun retryCleanup(): BridgeResult<SessionStatus> = executeGuardlessSync {
        val raw = transport.retryCleanup(ownerHandle.ownerId)
        StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseSessionStatus)
    }

    fun beginSignInAsync(
        appleId: ZeroizableBytes,
        password: ZeroizableBytes,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): CompletableFuture<BridgeResult<SignInOutcome>> {
        val idCopy = try {
            appleId.useCopy { it.copyOf() }
        } catch (_: Throwable) {
            return CompletableFuture.completedFuture(
                BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.INVALID_REQUEST, "Apple ID buffer is closed."),
                ),
            )
        }
        val pwCopy = try {
            password.useCopy { it.copyOf() }
        } catch (_: Throwable) {
            idCopy.fill(0)
            return CompletableFuture.completedFuture(
                BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.INVALID_REQUEST, "Password buffer is closed."),
                ),
            )
        }
        return submitOnWorker {
            try {
                beginSignInBlocking(idCopy, pwCopy, cancelToken)
            } finally {
                idCopy.fill(0)
                pwCopy.fill(0)
            }
        }
    }

    fun beginSignInBlocking(
        appleIdUtf8: ByteArray,
        passwordUtf8: ByteArray,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<SignInOutcome> {
        val idCopy = appleIdUtf8.copyOf()
        val pwCopy = passwordUtf8.copyOf()
        try {
            if (idCopy.isEmpty() || pwCopy.isEmpty()) {
                return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.INVALID_REQUEST, "Credentials must not be empty."),
                )
            }
            if (idCopy.size > BridgeConstants.MAX_APPLE_ID_BYTES ||
                pwCopy.size > BridgeConstants.MAX_PASSWORD_BYTES
            ) {
                return BridgeResult.Failure(
                    BridgeError.local(
                        BridgeErrorCode.PAYLOAD_TOO_LARGE,
                        "Credential secret exceeded bridge byte limit.",
                    ),
                )
            }
            val reqBytes = StrictJsonCodec.encodeObject(
                mapOf("schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION),
            ) ?: return BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
            )
            return executeCancellableBlocking(cancelToken) { opId ->
                val raw = transport.beginSignIn(ownerHandle.ownerId, opId, reqBytes, idCopy, pwCopy)
                StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseSignInOutcome)
            }
        } finally {
            idCopy.fill(0)
            pwCopy.fill(0)
        }
    }

    fun requestSmsCodeAsync(
        attempt: AuthAttemptHandle,
        phoneId: Int,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): CompletableFuture<BridgeResult<SecondFactorChallenge>> = submitOnWorker {
        requestSmsCodeBlocking(attempt, phoneId, cancelToken)
    }

    fun requestSmsCodeBlocking(
        attempt: AuthAttemptHandle,
        phoneId: Int,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<SecondFactorChallenge> {
        if (attempt.ownerId != ownerHandle.ownerId) {
            return BridgeResult.Failure(
                BridgeError.local(
                    BridgeErrorCode.INVALID_HANDLE,
                    "Auth attempt handle belongs to a different bridge owner.",
                ),
            )
        }
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "attempt" to mapOf(
                    "ownerId" to attempt.ownerId,
                    "attemptId" to attempt.attemptId,
                    "sessionGeneration" to attempt.sessionGeneration,
                ),
                "phoneId" to phoneId,
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.requestSmsCode(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseChallenge)
        }
    }

    fun verifySecondFactorAsync(
        attempt: AuthAttemptHandle,
        code: ZeroizableBytes,
        method: VerificationMethod,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): CompletableFuture<BridgeResult<SignInOutcome>> {
        val codeCopy = try {
            code.useCopy { it.copyOf() }
        } catch (_: Throwable) {
            return CompletableFuture.completedFuture(
                BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.INVALID_REQUEST, "Verification code buffer is closed."),
                ),
            )
        }
        return submitOnWorker {
            try {
                verifySecondFactorBlocking(attempt, codeCopy, method, cancelToken)
            } finally {
                codeCopy.fill(0)
            }
        }
    }

    fun verifySecondFactorBlocking(
        attempt: AuthAttemptHandle,
        codeUtf8: ByteArray,
        method: VerificationMethod,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<SignInOutcome> {
        val codeCopy = codeUtf8.copyOf()
        try {
            if (attempt.ownerId != ownerHandle.ownerId) {
                return BridgeResult.Failure(
                    BridgeError.local(
                        BridgeErrorCode.INVALID_HANDLE,
                        "Auth attempt handle belongs to a different bridge owner.",
                    ),
                )
            }
            if (codeCopy.isEmpty()) {
                return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.INVALID_REQUEST, "Verification code must not be empty."),
                )
            }
            if (codeCopy.size > BridgeConstants.MAX_VERIFICATION_CODE_BYTES) {
                return BridgeResult.Failure(
                    BridgeError.local(
                        BridgeErrorCode.PAYLOAD_TOO_LARGE,
                        "Verification code exceeded bridge byte limit.",
                    ),
                )
            }
            val methodFields = when (method) {
                VerificationMethod.TrustedDevice -> mapOf(
                    "method" to "TRUSTED_DEVICE",
                )
                is VerificationMethod.Sms -> mapOf(
                    "method" to "SMS",
                    "phoneId" to method.phoneId,
                )
            }
            val payload = LinkedHashMap<String, Any?>()
            payload["schemaVersion"] = BridgeConstants.DTO_SCHEMA_VERSION
            payload["attempt"] = mapOf(
                "ownerId" to attempt.ownerId,
                "attemptId" to attempt.attemptId,
                "sessionGeneration" to attempt.sessionGeneration,
            )
            payload.putAll(methodFields)

            val reqBytes = StrictJsonCodec.encodeObject(payload)
                ?: return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
                )
            return executeCancellableBlocking(cancelToken) { opId ->
                val raw = transport.verifySecondFactor(ownerHandle.ownerId, opId, reqBytes, codeCopy)
                StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseSignInOutcome)
            }
        } finally {
            codeCopy.fill(0)
        }
    }

    fun refreshSessionBlocking(
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<SessionStatus> = executeCancellableBlocking(cancelToken) { opId ->
        val raw = transport.refreshSession(ownerHandle.ownerId, opId)
        StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseSessionStatus)
    }

    fun logoutBlocking(
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<Unit> = executeCancellableBlocking(cancelToken) { opId ->
        val raw = transport.logout(ownerHandle.ownerId, opId)
        StrictJsonCodec.decodeEnvelope(raw) { Unit }
    }

    fun checkPrimaryZoneBlocking(
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<ZoneStatus> = executeCancellableBlocking(cancelToken) { opId ->
        val raw = transport.checkPrimaryZone(ownerHandle.ownerId, opId)
        StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseZoneStatus)
    }

    fun fetchLibraryPageBlocking(
        continuationMarker: String? = null,
        resultsLimit: Int = 100,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<PhotoPage> {
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "continuationMarker" to continuationMarker,
                "resultsLimit" to resultsLimit,
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.fetchLibraryPage(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parsePhotoPage)
        }
    }

    fun fetchChangesBlocking(
        syncToken: String? = null,
        resultsLimit: Int = 100,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<PhotoChangesPage> {
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "syncToken" to syncToken,
                "resultsLimit" to resultsLimit,
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.fetchChanges(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parsePhotoChangesPage)
        }
    }

    fun refreshAssetUrlsBlocking(
        masterRecordNames: List<String>,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<RefreshUrlsResult> {
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "masterRecordNames" to masterRecordNames,
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.refreshAssetUrls(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseRefreshUrlsResult)
        }
    }

    fun fetchAlbumsBlocking(
        pagination: PaginationLimits? = null,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<List<Album>> {
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "pagination" to pagination?.let {
                    mapOf("maxPages" to it.maxPages, "maxTrackedCursors" to it.maxTrackedCursors)
                },
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.fetchAlbums(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseAlbumsList)
        }
    }

    fun fetchAlbumAssetsBlocking(
        albumId: String,
        continuationMarker: String? = null,
        resultsLimit: Int = 100,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<AlbumAssetsPage> {
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "albumId" to albumId,
                "continuationMarker" to continuationMarker,
                "resultsLimit" to resultsLimit,
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.fetchAlbumAssets(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseAlbumAssetsPage)
        }
    }

    fun fetchSmartAlbumPageBlocking(
        smartAlbum: String,
        continuationMarker: String? = null,
        resultsLimit: Int = 100,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<PhotoPage> {
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "smartAlbum" to smartAlbum,
                "continuationMarker" to continuationMarker,
                "resultsLimit" to resultsLimit,
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.fetchSmartAlbumPage(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parsePhotoPage)
        }
    }

    fun fetchRecentlyDeletedPageBlocking(
        continuationMarker: String? = null,
        resultsLimit: Int = 100,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<PhotoPage> {
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "continuationMarker" to continuationMarker,
                "resultsLimit" to resultsLimit,
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.fetchRecentlyDeletedPage(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parsePhotoPage)
        }
    }

    fun fetchRecentlyDeletedIdsBlocking(
        startContinuationMarker: String? = null,
        pagination: PaginationLimits? = null,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<RecentlyDeletedIds> {
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "startContinuationMarker" to startContinuationMarker,
                "pagination" to pagination?.let {
                    mapOf("maxPages" to it.maxPages, "maxTrackedCursors" to it.maxTrackedCursors)
                },
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.fetchRecentlyDeletedIds(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseRecentlyDeletedIds)
        }
    }

    fun fetchCountsBlocking(
        indexCountIds: List<String>,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<LibraryCounts> {
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "indexCountIds" to indexCountIds,
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.fetchCounts(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseLibraryCounts)
        }
    }

    fun downloadMediaBlocking(
        request: DownloadMediaRequest,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<DownloadMediaResult> {
        if (request.handle.ownerId != ownerHandle.ownerId) {
            return BridgeResult.Failure(
                BridgeError.local(
                    BridgeErrorCode.INVALID_HANDLE,
                    "Media handle belongs to a different bridge owner.",
                ),
            )
        }
        if (!isValidArtifactKey(request.artifactKey)) {
            return BridgeResult.Failure(
                BridgeError.local(
                    BridgeErrorCode.POLICY_VIOLATION,
                    "Invalid artifact key; arbitrary filesystem paths are forbidden.",
                ),
            )
        }
        val reqBytes = StrictJsonCodec.encodeObject(
            mapOf(
                "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                "handle" to mapOf(
                    "ownerId" to request.handle.ownerId,
                    "generation" to request.handle.generation,
                    "tokenId" to request.handle.tokenId,
                    "variant" to request.handle.variant.wireName,
                ),
                "sizeClass" to request.sizeClass.wireName,
                "expectedKind" to request.expectedKind.wireName,
                "range" to request.range?.let {
                    mapOf("start" to it.start, "endInclusive" to it.endInclusive)
                },
                "maxBytesOverride" to request.maxBytesOverride,
                "artifactKey" to request.artifactKey,
            ),
        ) ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Request DTO exceeded 1 MiB."),
        )
        return executeCancellableBlocking(cancelToken) { opId ->
            val raw = transport.downloadMedia(ownerHandle.ownerId, opId, reqBytes)
            StrictJsonCodec.decodeEnvelope(raw, StrictJsonCodec::parseDownloadMediaResult)
        }
    }

    private fun <T> submitOnWorker(task: () -> BridgeResult<T>): CompletableFuture<BridgeResult<T>> {
        if (closed.get()) {
            return CompletableFuture.completedFuture(
                BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.HANDLE_CLOSED, "Bridge handle has already been closed."),
                ),
            )
        }
        return try {
            CompletableFuture.supplyAsync({ task() }, workerPool)
        } catch (_: Throwable) {
            CompletableFuture.completedFuture(
                BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.HANDLE_CLOSED, "Bridge worker pool is shut down."),
                ),
            )
        }
    }

    private fun <T> executeGuardlessSync(block: () -> BridgeResult<T>): BridgeResult<T> {
        checkPreconditions()?.let { return BridgeResult.Failure(it) }
        return try {
            block()
        } catch (_: Throwable) {
            BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.INTERNAL_PANIC, "Unexpected error crossing JNI boundary."),
            )
        }
    }

    private fun <T> executeCancellableBlocking(
        cancelToken: BridgeCancellationToken,
        block: (opId: Long) -> BridgeResult<T>,
    ): BridgeResult<T> {
        checkPreconditions()?.let { return BridgeResult.Failure(it) }
        if (cancelToken.isCancelled()) {
            return BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.CANCELLED, "The operation was cancelled."),
            )
        }
        val opId = nextOpId.getAndIncrement()
        cancelToken.bind {
            if (!closed.get() && !CallbackReentrancyState.isInCallback()) {
                try {
                    transport.cancelOperation(ownerHandle.ownerId, opId)
                } catch (_: Throwable) {
                    // Best-effort cancellation signal.
                }
            }
        }
        return try {
            block(opId)
        } catch (_: Throwable) {
            BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.INTERNAL_PANIC, "Unexpected error crossing JNI boundary."),
            )
        } finally {
            cancelToken.unbind()
        }
    }

    private fun checkPreconditions(): BridgeError? {
        if (CallbackReentrancyState.isInCallback()) {
            return BridgeError.local(
                BridgeErrorCode.REENTRANCY_DENIED,
                "Reentrant bridge invocation from inside a SessionStore callback is forbidden.",
            )
        }
        if (isMainThread()) {
            return BridgeError.local(
                BridgeErrorCode.MAIN_THREAD_BLOCKED,
                "Blocking JNI calls are forbidden on the Android UI/main thread.",
            )
        }
        if (closed.get()) {
            return BridgeError.local(
                BridgeErrorCode.HANDLE_CLOSED,
                "Bridge handle has already been closed.",
            )
        }
        return null
    }

    companion object {
        fun isValidArtifactKey(key: String): Boolean {
            if (key.isEmpty() || key.length > BridgeConstants.MAX_ARTIFACT_KEY_LEN) return false
            for (ch in key) {
                val ok = (ch in 'a'..'z') || (ch in 'A'..'Z') || (ch in '0'..'9') || ch == '-' || ch == '_'
                if (!ok) return false
            }
            return true
        }

        /**
         * Performs an explicit ABI handshake and creates an owned [JniBridgeClient].
         *
         * Fails closed on ABI mismatch, DTO schema mismatch, main-thread invocation, or
         * reentrant callback invocation.
         */
        fun create(
            config: JniBridgeConfig,
            store: BridgeSessionStore,
            transport: NativeBridgeTransport = JniNativeTransport(),
            isMainThread: () -> Boolean = DefaultMainThreadDetector::isMainThread,
        ): BridgeResult<JniBridgeClient> {
            if (CallbackReentrancyState.isInCallback()) {
                return BridgeResult.Failure(
                    BridgeError.local(
                        BridgeErrorCode.REENTRANCY_DENIED,
                        "Reentrant bridge creation from inside a callback is forbidden.",
                    ),
                )
            }
            if (isMainThread()) {
                return BridgeResult.Failure(
                    BridgeError.local(
                        BridgeErrorCode.MAIN_THREAD_BLOCKED,
                        "Bridge creation is forbidden on the Android UI/main thread.",
                    ),
                )
            }
            val handshakeReq = StrictJsonCodec.encodeObject(
                mapOf(
                    "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                    "expectedAbiMajor" to BridgeConstants.JNI_ABI_MAJOR,
                    "expectedAbiMinor" to BridgeConstants.JNI_ABI_MINOR,
                    "expectedDtoSchemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                ),
            ) ?: return BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Handshake payload exceeded 1 MiB."),
            )
            val handshakeRaw = try {
                transport.handshake(handshakeReq)
            } catch (_: Throwable) {
                return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.INTERNAL_PANIC, "Native handshake call failed."),
                )
            }
            val handshakeResult = when (
                val decoded = StrictJsonCodec.decodeEnvelope(handshakeRaw, StrictJsonCodec::parseHandshake)
            ) {
                is BridgeResult.Failure -> return decoded
                is BridgeResult.Success -> decoded.value
                is BridgeResult.CommittedAfterCancel -> decoded.value
            }
            if (!handshakeResult.compatible) {
                return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.ABI_MISMATCH, "Native bridge ABI is incompatible."),
                )
            }

            val createReq = StrictJsonCodec.encodeObject(
                mapOf(
                    "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                    "region" to config.region.wireName,
                    "maxConcurrentOps" to config.maxConcurrentOps,
                    "maxMediaHandles" to config.maxMediaHandles,
                    "stagedMediaRoot" to config.stagedMediaRoot,
                ),
            ) ?: return BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE, "Create request exceeded 1 MiB."),
            )
            val callbackAdapter = SessionStoreCallbackAdapter(store)
            val createRaw = try {
                transport.createBridge(createReq, callbackAdapter)
            } catch (_: Throwable) {
                return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.INTERNAL_PANIC, "Native createBridge call failed."),
                )
            }
            val ownerId = when (
                val decoded = StrictJsonCodec.decodeEnvelope(createRaw) { obj ->
                    (obj["ownerId"] as? Number)?.toLong()
                }
            ) {
                is BridgeResult.Failure -> return decoded
                is BridgeResult.Success -> decoded.value
                is BridgeResult.CommittedAfterCancel -> decoded.value
            }
            if (ownerId <= 0L) {
                return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.INVALID_HANDLE, "Native returned invalid owner handle."),
                )
            }

            val threadCounter = AtomicInteger(1)
            val workerPool = Executors.newFixedThreadPool(
                config.workerThreadCount.coerceIn(1, 8),
                ThreadFactory { r ->
                    Thread(r, "acloudroid-jni-worker-${threadCounter.getAndIncrement()}").apply {
                        isDaemon = true
                    }
                },
            )
            return BridgeResult.Success(
                JniBridgeClient(
                    ownerHandle = BridgeOwnerHandle(ownerId),
                    region = config.region,
                    handshake = handshakeResult,
                    transport = transport,
                    workerPool = workerPool,
                    isMainThread = isMainThread,
                ),
            )
        }
    }
}
