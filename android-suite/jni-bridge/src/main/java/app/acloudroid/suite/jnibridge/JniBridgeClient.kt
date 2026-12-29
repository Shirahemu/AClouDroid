package app.acloudroid.suite.jnibridge

import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Explicit bridge lifecycle state preventing reentrant close corruption and supporting
 * retryable teardown if native close fails.
 */
enum class BridgeLifecycleState {
    OPEN,
    CLOSING,
    CLOSING_RETRYABLE,
    CLOSED,
}

/**
 * Single-use cooperative cancellation token bound to one in-flight bridge operation.
 *
 * Calling [cancel] signals Rust's `nativeCancelOperation(ownerId, opId)` idempotently
 * (including before native registration via Rust's pending-cancellation handshake).
 * Reusing the same token across multiple operations fails closed with [BridgeErrorCode.CONFLICT].
 */
class BridgeCancellationToken {
    private val cancelled = AtomicBoolean(false)
    private val claimed = AtomicBoolean(false)

    @Volatile
    private var preStartHook: (() -> Unit)? = null

    @Volatile
    private var onCancelHook: (() -> Unit)? = null

    fun isCancelled(): Boolean = cancelled.get()

    fun cancel() {
        if (cancelled.compareAndSet(false, true)) {
            preStartHook?.invoke()
            onCancelHook?.invoke()
        }
    }

    internal fun tryClaim(): Boolean = claimed.compareAndSet(false, true)

    internal fun bindPreStart(hook: () -> Unit) {
        preStartHook = hook
        if (cancelled.get()) {
            hook()
        }
    }

    internal fun clearPreStart() {
        preStartHook = null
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
 * Cooperative [CompletableFuture] returned by async bridge operations.
 *
 * - Calling [cancel] while the task is still queued atomically removes it from the worker queue,
 *   wipes secret buffers exactly once, releases the admission permit, and prevents execution.
 * - Calling [cancel] on an already-running operation signals [cancelToken] cooperatively and
 *   returns `false` (does NOT short-circuit with `CancellationException`), preserving any
 *   irreversible [BridgeResult.CommittedAfterCancel] terminal outcome for the UI.
 */
class BridgeOperationFuture<T> internal constructor(
    val cancelToken: BridgeCancellationToken,
    private val onPreStartCancel: () -> Boolean,
) : CompletableFuture<BridgeResult<T>>() {
    private val terminalOutcomeRef = AtomicReference<BridgeResult<T>?>(null)

    fun terminalOutcome(): BridgeResult<T>? = terminalOutcomeRef.get()

    internal fun completeOutcome(result: BridgeResult<T>) {
        terminalOutcomeRef.compareAndSet(null, result)
        super.complete(result)
    }

    internal fun cancelPreStartOutcome(result: BridgeResult<T>) {
        terminalOutcomeRef.compareAndSet(null, result)
        super.cancel(false)
    }

    override fun cancel(mayInterruptIfRunning: Boolean): Boolean {
        val abortedPreStart = onPreStartCancel()
        cancelToken.cancel()
        return abortedPreStart
    }
}

/**
 * Configuration for creating a [JniBridgeClient].
 *
 * Raw filesystem paths are intentionally absent from this configuration; media staging
 * requires the Review #9 owner/epoch/generation staging lease.
 */
data class JniBridgeConfig(
    val region: BridgeRegion,
    val maxConcurrentOps: Int = BridgeConstants.DEFAULT_MAX_CONCURRENT_OPS,
    val maxMediaHandles: Int = BridgeConstants.DEFAULT_MAX_MEDIA_HANDLES,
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
 * - Explicit ABI & DTO schema handshake before creating a bridge handle.
 * - Rejects calls from the Android UI/main thread ([BridgeErrorCode.MAIN_THREAD_BLOCKED])
 *   and reentrant calls from inside `SessionStore` callbacks ([BridgeErrorCode.REENTRANCY_DENIED])
 *   BEFORE mutating lifecycle state (including [closeBridge]).
 * - Strictly bounded async admission & `ArrayBlockingQueue` checked BEFORE copying secrets,
 *   with guaranteed exactly-once secret buffer wiping across reject, `shutdownNow`, pre-start
 *   cancel, invalid input, exception, and success.
 * - Single-use [BridgeCancellationToken] with pending-cancellation handshake and exact
 *   pre-commit vs post-commit semantics ([BridgeResult.CommittedAfterCancel]).
 */
class JniBridgeClient private constructor(
    val ownerHandle: BridgeOwnerHandle,
    val region: BridgeRegion,
    val handshake: AbiHandshakeResult,
    private val transport: NativeBridgeTransport,
    private val workerPool: ThreadPoolExecutor,
    private val workerThreadGroupName: String,
    private val asyncAdmission: Semaphore,
    private val isMainThread: () -> Boolean,
) : AutoCloseable {
    private val lifecycle = AtomicReference(BridgeLifecycleState.OPEN)
    private val nextOpId = AtomicLong(1L)

    fun lifecycleState(): BridgeLifecycleState = lifecycle.get()

    fun isClosed(): Boolean = lifecycle.get() == BridgeLifecycleState.CLOSED

    /**
     * Lifecycle-safe, retryable, idempotent teardown.
     *
     * - Reentrant call from inside a `SessionStore` callback is rejected BEFORE mutating state.
     * - Main/UI thread call is rejected BEFORE mutating state.
     * - If native `closeBridge` fails, state transitions to [BridgeLifecycleState.CLOSING_RETRYABLE]
     *   so new operations are blocked while teardown can be retried cleanly.
     * - Never self-joins if invoked from a worker pool thread.
     */
    fun closeBridge(): BridgeResult<Unit> {
        if (CallbackReentrancyState.isInCallback()) {
            return BridgeResult.Failure(
                BridgeError.local(
                    BridgeErrorCode.REENTRANCY_DENIED,
                    "Reentrant closeBridge from inside a SessionStore callback is forbidden.",
                ),
            )
        }
        if (isMainThread()) {
            return BridgeResult.Failure(
                BridgeError.local(
                    BridgeErrorCode.MAIN_THREAD_BLOCKED,
                    "Blocking closeBridge is forbidden on the Android UI/main thread.",
                ),
            )
        }

        while (true) {
            when (val current = lifecycle.get()) {
                BridgeLifecycleState.CLOSED -> return BridgeResult.Success(Unit)
                BridgeLifecycleState.CLOSING -> return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.CONFLICT, "Bridge close is already in progress."),
                )
                BridgeLifecycleState.OPEN, BridgeLifecycleState.CLOSING_RETRYABLE -> {
                    if (lifecycle.compareAndSet(current, BridgeLifecycleState.CLOSING)) {
                        break
                    }
                }
            }
        }

        val nativeResult = try {
            val raw = transport.closeBridge(ownerHandle.ownerId)
            StrictJsonCodec.decodeEnvelope(raw) { Unit }
        } catch (_: Throwable) {
            BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.INTERNAL_PANIC, "Native closeBridge call failed."),
            )
        }

        if (nativeResult is BridgeResult.Failure) {
            lifecycle.set(BridgeLifecycleState.CLOSING_RETRYABLE)
            return nativeResult
        }

        lifecycle.set(BridgeLifecycleState.CLOSED)
        shutdownWorkerPoolAndWipeQueuedSecrets()
        return BridgeResult.Success(Unit)
    }

    override fun close() {
        closeBridge()
    }

    private fun shutdownWorkerPoolAndWipeQueuedSecrets() {
        val drained = workerPool.shutdownNow()
        for (runnable in drained) {
            if (runnable is ManagedSecretTask<*>) {
                runnable.abortBeforeRun(
                    BridgeError.local(BridgeErrorCode.HANDLE_CLOSED, "Bridge was closed before task started."),
                )
            }
        }
        val onOwnWorker = Thread.currentThread().name.startsWith(workerThreadGroupName)
        if (!onOwnWorker) {
            try {
                workerPool.awaitTermination(2, TimeUnit.SECONDS)
            } catch (_: InterruptedException) {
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
        storeAttemptId: Long,
        appleId: ZeroizableBytes,
        password: ZeroizableBytes,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeOperationFuture<SignInOutcome> {
        if (CallbackReentrancyState.isInCallback()) {
            return failedFuture(
                cancelToken,
                BridgeErrorCode.REENTRANCY_DENIED,
                "Reentrant async bridge invocation from inside a SessionStore callback is forbidden.",
            )
        }
        if (storeAttemptId <= 0L) {
            return failedFuture(
                cancelToken,
                BridgeErrorCode.INVALID_REQUEST,
                "Authoritative storeAttemptId from authorizeSignInAttempt() must be positive.",
            )
        }
        if (lifecycle.get() != BridgeLifecycleState.OPEN) {
            return failedFuture(cancelToken, BridgeErrorCode.HANDLE_CLOSED, "Bridge handle is closing or closed.")
        }
        if (cancelToken.isCancelled()) {
            return failedFuture(cancelToken, BridgeErrorCode.CANCELLED, "The operation was cancelled.")
        }
        val idSize = try {
            appleId.size()
        } catch (_: Throwable) {
            return failedFuture(cancelToken, BridgeErrorCode.INVALID_REQUEST, "Apple ID buffer is closed.")
        }
        val pwSize = try {
            password.size()
        } catch (_: Throwable) {
            return failedFuture(cancelToken, BridgeErrorCode.INVALID_REQUEST, "Password buffer is closed.")
        }
        if (idSize == 0 || pwSize == 0) {
            return failedFuture(cancelToken, BridgeErrorCode.INVALID_REQUEST, "Credentials must not be empty.")
        }
        if (idSize > BridgeConstants.MAX_APPLE_ID_BYTES || pwSize > BridgeConstants.MAX_PASSWORD_BYTES) {
            return failedFuture(
                cancelToken,
                BridgeErrorCode.PAYLOAD_TOO_LARGE,
                "Credential secret exceeded bridge byte limit.",
            )
        }
        // Bounded admission check BEFORE copying any secret bytes!
        if (!asyncAdmission.tryAcquire()) {
            return failedFuture(cancelToken, BridgeErrorCode.QUEUE_FULL, "Bridge async queue is at capacity.")
        }

        val idCopy: ByteArray
        val pwCopy: ByteArray
        try {
            idCopy = appleId.useCopy { it.copyOf() }
        } catch (_: Throwable) {
            asyncAdmission.release()
            return failedFuture(cancelToken, BridgeErrorCode.INVALID_REQUEST, "Apple ID buffer is closed.")
        }
        try {
            pwCopy = password.useCopy { it.copyOf() }
        } catch (_: Throwable) {
            idCopy.fill(0)
            asyncAdmission.release()
            return failedFuture(cancelToken, BridgeErrorCode.INVALID_REQUEST, "Password buffer is closed.")
        }

        return enqueueSecretTask(
            secretBuffers = arrayOf(idCopy, pwCopy),
            cancelToken = cancelToken,
        ) {
            beginSignInBlocking(storeAttemptId, idCopy, pwCopy, cancelToken)
        }
    }

    fun beginSignInBlocking(
        storeAttemptId: Long,
        appleIdUtf8: ByteArray,
        passwordUtf8: ByteArray,
        cancelToken: BridgeCancellationToken = BridgeCancellationToken(),
    ): BridgeResult<SignInOutcome> {
        val idCopy = appleIdUtf8.copyOf()
        val pwCopy = passwordUtf8.copyOf()
        try {
            if (storeAttemptId <= 0L) {
                return BridgeResult.Failure(
                    BridgeError.local(
                        BridgeErrorCode.INVALID_REQUEST,
                        "Authoritative storeAttemptId from authorizeSignInAttempt() must be positive.",
                    ),
                )
            }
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
                mapOf(
                    "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                    "storeAttemptId" to storeAttemptId,
                ),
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
    ): BridgeOperationFuture<SecondFactorChallenge> {
        if (CallbackReentrancyState.isInCallback()) {
            return failedFuture(
                cancelToken,
                BridgeErrorCode.REENTRANCY_DENIED,
                "Reentrant async bridge invocation from inside a SessionStore callback is forbidden.",
            )
        }
        if (lifecycle.get() != BridgeLifecycleState.OPEN) {
            return failedFuture(cancelToken, BridgeErrorCode.HANDLE_CLOSED, "Bridge handle is closing or closed.")
        }
        if (cancelToken.isCancelled()) {
            return failedFuture(cancelToken, BridgeErrorCode.CANCELLED, "The operation was cancelled.")
        }
        if (!asyncAdmission.tryAcquire()) {
            return failedFuture(cancelToken, BridgeErrorCode.QUEUE_FULL, "Bridge async queue is at capacity.")
        }
        return enqueueSecretTask(emptyArray(), cancelToken) {
            requestSmsCodeBlocking(attempt, phoneId, cancelToken)
        }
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
    ): BridgeOperationFuture<SignInOutcome> {
        if (CallbackReentrancyState.isInCallback()) {
            return failedFuture(
                cancelToken,
                BridgeErrorCode.REENTRANCY_DENIED,
                "Reentrant async bridge invocation from inside a SessionStore callback is forbidden.",
            )
        }
        if (lifecycle.get() != BridgeLifecycleState.OPEN) {
            return failedFuture(cancelToken, BridgeErrorCode.HANDLE_CLOSED, "Bridge handle is closing or closed.")
        }
        if (cancelToken.isCancelled()) {
            return failedFuture(cancelToken, BridgeErrorCode.CANCELLED, "The operation was cancelled.")
        }
        val codeSize = try {
            code.size()
        } catch (_: Throwable) {
            return failedFuture(cancelToken, BridgeErrorCode.INVALID_REQUEST, "Verification code buffer is closed.")
        }
        if (codeSize == 0) {
            return failedFuture(cancelToken, BridgeErrorCode.INVALID_REQUEST, "Verification code must not be empty.")
        }
        if (codeSize > BridgeConstants.MAX_VERIFICATION_CODE_BYTES) {
            return failedFuture(
                cancelToken,
                BridgeErrorCode.PAYLOAD_TOO_LARGE,
                "Verification code exceeded bridge byte limit.",
            )
        }
        if (!asyncAdmission.tryAcquire()) {
            return failedFuture(cancelToken, BridgeErrorCode.QUEUE_FULL, "Bridge async queue is at capacity.")
        }
        val codeCopy = try {
            code.useCopy { it.copyOf() }
        } catch (_: Throwable) {
            asyncAdmission.release()
            return failedFuture(cancelToken, BridgeErrorCode.INVALID_REQUEST, "Verification code buffer is closed.")
        }
        return enqueueSecretTask(arrayOf(codeCopy), cancelToken) {
            verifySecondFactorBlocking(attempt, codeCopy, method, cancelToken)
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
                VerificationMethod.TrustedDevice -> mapOf("method" to "TRUSTED_DEVICE")
                is VerificationMethod.Sms -> mapOf("method" to "SMS", "phoneId" to method.phoneId)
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

    fun readScopedBlocking(generation:Long, operation:ScopedReadOperation,
                           cancelToken:BridgeCancellationToken=BridgeCancellationToken()): BridgeResult<ByteArray> {
        val bytes=StrictJsonCodec.encodeObject(mapOf("schemaVersion" to 2, "generation" to generation, "operation" to operation.fields()))
            ?: return BridgeResult.Failure(BridgeError.local(BridgeErrorCode.PAYLOAD_TOO_LARGE,"Scoped request too large."))
        return executeCancellableBlocking(cancelToken) { id ->
            StrictJsonCodec.decodeEnvelope(transport.scopedRead(ownerHandle.ownerId,id,bytes),StrictJsonCodec::encodeObject)
        }
    }

    /** No credentials enter Kotlin. Native returns POLICY_VIOLATION unless this is a fixture-only bridge. */
    fun openFixtureSessionBlocking(storeAttemptId:Long): BridgeResult<SessionStatus> {
        val request=StrictJsonCodec.encodeObject(mapOf("schemaVersion" to 1,"storeAttemptId" to storeAttemptId))
            ?: return BridgeResult.Failure(BridgeError.local(BridgeErrorCode.INVALID_REQUEST,"Invalid fixture request."))
        val begin=executeCancellableBlocking(BridgeCancellationToken()) { id ->
            StrictJsonCodec.decodeEnvelope(transport.beginFixture(ownerHandle.ownerId,id,request),StrictJsonCodec::parseSignInOutcome)
        }
        fun finish(outcome: SignInOutcome, committed:Boolean): BridgeResult<SessionStatus> =
            if (outcome is SignInOutcome.Authenticated) {
                if (committed) BridgeResult.CommittedAfterCancel(outcome.status) else BridgeResult.Success(outcome.status)
            } else BridgeResult.Failure(BridgeError.local(BridgeErrorCode.POLICY_VIOLATION,"Fixture authentication incomplete."))
        when (begin) {
            is BridgeResult.Failure -> return begin
            is BridgeResult.CommittedAfterCancel -> return finish(begin.value,true)
            is BridgeResult.Success -> {
                val first=begin.value
                if (first !is SignInOutcome.SecondFactorRequired) return finish(first,false)
                val a=first.attempt
                val second=StrictJsonCodec.encodeObject(mapOf("schemaVersion" to 1,"attempt" to mapOf("ownerId" to a.ownerId,"attemptId" to a.attemptId,"sessionGeneration" to a.sessionGeneration),"method" to "TRUSTED_DEVICE"))
                    ?: return BridgeResult.Failure(BridgeError.local(BridgeErrorCode.INVALID_REQUEST,"Invalid fixture verification request."))
                return when(val result=executeCancellableBlocking(BridgeCancellationToken()) { id ->
                    StrictJsonCodec.decodeEnvelope(transport.verifyFixture(ownerHandle.ownerId,id,second),StrictJsonCodec::parseSignInOutcome)
                }) {
                    is BridgeResult.Failure -> result
                    is BridgeResult.Success -> finish(result.value,false)
                    is BridgeResult.CommittedAfterCancel -> finish(result.value,true)
                }
            }
        }
    }

    private fun <T> enqueueSecretTask(
        secretBuffers: Array<ByteArray>,
        cancelToken: BridgeCancellationToken,
        taskBody: () -> BridgeResult<T>,
    ): BridgeOperationFuture<T> {
        val managed = ManagedSecretTask(
            secretBuffers = secretBuffers,
            admission = asyncAdmission,
            workerPool = workerPool,
            cancelToken = cancelToken,
            taskBody = taskBody,
        )
        cancelToken.bindPreStart {
            managed.abortBeforeRun(
                BridgeError.local(BridgeErrorCode.CANCELLED, "The operation was cancelled."),
                markFutureCancelled = false,
            )
        }
        return try {
            workerPool.execute(managed)
            if (cancelToken.isCancelled()) {
                managed.abortBeforeRun(
                    BridgeError.local(BridgeErrorCode.CANCELLED, "The operation was cancelled."),
                    markFutureCancelled = false,
                )
            }
            managed.future
        } catch (_: RejectedExecutionException) {
            val code = if (lifecycle.get() == BridgeLifecycleState.OPEN) {
                BridgeErrorCode.QUEUE_FULL
            } else {
                BridgeErrorCode.HANDLE_CLOSED
            }
            managed.abortBeforeRun(
                BridgeError.local(code, "Bridge async queue rejected task."),
                markFutureCancelled = false,
            )
            managed.future
        } catch (_: Throwable) {
            managed.abortBeforeRun(
                BridgeError.local(BridgeErrorCode.INTERNAL_PANIC, "Failed to enqueue bridge task."),
                markFutureCancelled = false,
            )
            managed.future
        }
    }

    private fun <T> failedFuture(
        cancelToken: BridgeCancellationToken,
        code: BridgeErrorCode,
        message: String,
    ): BridgeOperationFuture<T> {
        val future = BridgeOperationFuture<T>(cancelToken) { false }
        future.completeOutcome(BridgeResult.Failure(BridgeError.local(code, message)))
        return future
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
        if (!cancelToken.tryClaim()) {
            return BridgeResult.Failure(
                BridgeError.local(
                    BridgeErrorCode.CONFLICT,
                    "Cancellation token cannot be reused across multiple operations.",
                ),
            )
        }
        if (cancelToken.isCancelled()) {
            return BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.CANCELLED, "The operation was cancelled."),
            )
        }
        val opId = nextOpId.getAndIncrement()
        if (opId <= 0L) return BridgeResult.Failure(BridgeError.local(BridgeErrorCode.QUEUE_FULL,"Bridge operation identifiers exhausted."))
        cancelToken.bind {
            if (lifecycle.get() == BridgeLifecycleState.OPEN && !CallbackReentrancyState.isInCallback()) {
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
        if (lifecycle.get() != BridgeLifecycleState.OPEN) {
            return BridgeError.local(
                BridgeErrorCode.HANDLE_CLOSED,
                "Bridge handle is closing or closed.",
            )
        }
        return null
    }

    private class ManagedSecretTask<T>(
        private val secretBuffers: Array<ByteArray>,
        private val admission: Semaphore,
        private val workerPool: ThreadPoolExecutor,
        private val cancelToken: BridgeCancellationToken,
        private val taskBody: () -> BridgeResult<T>,
    ) : Runnable {
        private val started = AtomicBoolean(false)
        private val wiped = AtomicBoolean(false)
        private val permitReleased = AtomicBoolean(false)

        val future: BridgeOperationFuture<T> = BridgeOperationFuture(cancelToken) {
            abortBeforeRun(
                BridgeError.local(BridgeErrorCode.CANCELLED, "The operation was cancelled."),
                markFutureCancelled = true,
            )
        }

        fun abortBeforeRun(
            error: BridgeError,
            markFutureCancelled: Boolean = false,
        ): Boolean {
            if (!started.compareAndSet(false, true)) {
                return false
            }
            cancelToken.clearPreStart()
            workerPool.remove(this)
            wipeOnce()
            releasePermitOnce()
            val outcome = BridgeResult.Failure(error)
            if (markFutureCancelled) {
                future.cancelPreStartOutcome(outcome)
            } else {
                future.completeOutcome(outcome)
            }
            return true
        }

        override fun run() {
            if (!started.compareAndSet(false, true)) {
                return
            }
            cancelToken.clearPreStart()
            try {
                if (cancelToken.isCancelled()) {
                    future.completeOutcome(
                        BridgeResult.Failure(
                            BridgeError.local(BridgeErrorCode.CANCELLED, "The operation was cancelled."),
                        ),
                    )
                    return
                }
                val result = try {
                    taskBody()
                } catch (_: Throwable) {
                    BridgeResult.Failure(
                        BridgeError.local(
                            BridgeErrorCode.INTERNAL_PANIC,
                            "Unexpected error in bridge worker task.",
                        ),
                    )
                }
                future.completeOutcome(result)
            } finally {
                wipeOnce()
                releasePermitOnce()
            }
        }

        private fun wipeOnce() {
            if (wiped.compareAndSet(false, true)) {
                for (buf in secretBuffers) {
                    buf.fill(0)
                }
            }
        }

        private fun releasePermitOnce() {
            if (permitReleased.compareAndSet(false, true)) {
                admission.release()
            }
        }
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
        fun createScoped(
            config: ScopedBridgeConfig, store: BridgeSessionStore,
        ): BridgeResult<JniBridgeClient> {
            if (!config.validApplication()) return BridgeResult.Failure(BridgeError.local(BridgeErrorCode.POLICY_VIOLATION,"Invalid application scope."))
            return try {
                create(JniBridgeConfig(config.region,config.maxConcurrentOps,config.maxMediaHandles,config.workerThreadCount),store,scoped=config)
            } catch (_: Throwable) {
                BridgeResult.Failure(BridgeError.local(BridgeErrorCode.ABI_MISMATCH,"Scoped native bridge unavailable."))
            }
        }

        fun create(
            config: JniBridgeConfig,
            store: BridgeSessionStore,
            transport: NativeBridgeTransport = JniNativeTransport(),
            isMainThread: () -> Boolean = DefaultMainThreadDetector::isMainThread,
            scoped: ScopedBridgeConfig? = null,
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
            val boundedMaxOps = config.maxConcurrentOps.coerceIn(
                1,
                BridgeConstants.MAX_CONFIGURABLE_CONCURRENT_OPS,
            )
            val handshakeReq = StrictJsonCodec.encodeObject(
                mapOf(
                    "schemaVersion" to BridgeConstants.DTO_SCHEMA_VERSION,
                    "expectedAbiMajor" to BridgeConstants.JNI_ABI_MAJOR,
                    "expectedAbiMinor" to (if (scoped == null) 0 else BridgeConstants.JNI_ABI_MINOR),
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
            if (!handshakeResult.compatible || (scoped != null && handshakeResult.abiMinor < BridgeConstants.JNI_ABI_MINOR)) {
                return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.ABI_MISMATCH, "Native bridge ABI is incompatible."),
                )
            }

            val createReq = StrictJsonCodec.encodeObject(
                mapOf(
                    "schemaVersion" to (if (scoped == null) BridgeConstants.DTO_SCHEMA_VERSION else 2),
                    "region" to config.region.wireName,
                    "maxConcurrentOps" to boundedMaxOps,
                    "maxMediaHandles" to config.maxMediaHandles,
                ) + (scoped?.let { mapOf("service" to it.service.name, "applicationId" to it.applicationId) } ?: emptyMap()),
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

            val threads = config.workerThreadCount.coerceIn(1, 8)
            val threadCounter = AtomicInteger(1)
            val prefix = "acloudroid-jni-w-$ownerId-"
            val workerPool = ThreadPoolExecutor(
                threads,
                threads,
                0L,
                TimeUnit.MILLISECONDS,
                ArrayBlockingQueue(boundedMaxOps),
                ThreadFactory { r ->
                    Thread(r, "$prefix${threadCounter.getAndIncrement()}").apply {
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
                    workerThreadGroupName = prefix,
                    asyncAdmission = Semaphore(boundedMaxOps),
                    isMainThread = isMainThread,
                ),
            )
        }
    }
}
