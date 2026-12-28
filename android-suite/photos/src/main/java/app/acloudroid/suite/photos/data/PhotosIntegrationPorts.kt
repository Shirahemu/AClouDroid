package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.model.PhotosAuthAttemptHandle
import app.acloudroid.suite.photos.model.PhotosBridgeSessionStateKind
import app.acloudroid.suite.photos.model.PhotosCleanupOutcome
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosMediaHandle
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.model.PhotosStartupStorageState

/**
 * Strict `clientId` contract per lead decision:
 * - Length 1..64 inclusive.
 * - ASCII `[A-Za-z0-9_-]` only.
 * - Zero truncation and zero normalization (whitespace, Unicode, or >64 chars fail closed).
 */
object PhotosBridgeClientIdPolicy {
    const val MIN_LENGTH: Int = 1
    const val MAX_LENGTH: Int = 64

    fun isValid(raw: String): Boolean {
        if (raw.length !in MIN_LENGTH..MAX_LENGTH) return false
        for (ch in raw) {
            val isAsciiAlphaNum = (ch in 'A'..'Z') || (ch in 'a'..'z') || (ch in '0'..'9')
            if (!isAsciiAlphaNum && ch != '_' && ch != '-') {
                return false
            }
        }
        return true
    }

    fun requireValid(raw: String): String {
        require(isValid(raw)) {
            "Invalid clientId: must be 1..64 ASCII [A-Za-z0-9_-] without truncation or normalization"
        }
        return raw
    }
}

/**
 * Narrow JNI `load` frame status boundary per lead decision:
 * - `READ_FAILED = 0x02`.
 * - Any unknown status tag or truncated/corrupted frame fails closed (never treated as clean/empty).
 */
object PhotosJniLoadFramePolicy {
    const val STATUS_OK_EMPTY: Byte = 0x00
    const val STATUS_OK_PRESENT: Byte = 0x01
    const val STATUS_READ_FAILED: Byte = 0x02

    fun parseLoadStatusByte(frame: ByteArray?): PhotosStartupStorageState {
        if (frame == null || frame.isEmpty()) {
            return PhotosStartupStorageState.Uncertain
        }
        return when (frame[0]) {
            STATUS_OK_EMPTY -> {
                if (frame.size == 1) PhotosStartupStorageState.Clean else PhotosStartupStorageState.Uncertain
            }

            STATUS_OK_PRESENT -> {
                if (frame.size > 1) PhotosStartupStorageState.RequiresCleanup else PhotosStartupStorageState.Uncertain
            }

            STATUS_READ_FAILED -> PhotosStartupStorageState.Uncertain
            else -> PhotosStartupStorageState.Uncertain
        }
    }
}

/**
 * Unified bridge outcome aligned with the draft `JniBridgeClient` `BridgeResult` contract:
 * - [Success]: normal completion.
 * - [CommittedAfterCancel]: cancellation raced with an irreversible commit; caller MUST either
 *   adopt [committedValue] or explicitly clear/logout it (never silently discard).
 * - [Failure]: typed failure optionally reporting the bridge's current [PhotosBridgeSessionStateKind].
 */
sealed interface PhotosBridgeResult<out T> {
    data class Success<T>(val value: T) : PhotosBridgeResult<T>
    data class CommittedAfterCancel<T>(val committedValue: T) : PhotosBridgeResult<T>
    data class Failure(
        val errorCode: PhotosErrorCode,
        val sessionStateKind: PhotosBridgeSessionStateKind? = null,
    ) : PhotosBridgeResult<Nothing>
}

/**
 * Mandatory attempt-bound initial persistence binding (PR #9):
 * - Initial session persistence is permitted ONLY when bound to an active [attemptHandle]
 *   (`owner + attempt + generation`) and a strictly validated `clientId` (1..64 ASCII `[A-Za-z0-9_-]`).
 * - Legacy unguarded `READY`-state save without an active attempt handle is strictly forbidden.
 */
data class PhotosInitialPersistenceBinding(
    val attemptHandle: PhotosAuthAttemptHandle,
    val clientId: String,
) {
    init {
        PhotosBridgeClientIdPolicy.requireValid(clientId)
    }

    override fun toString(): String =
        "PhotosInitialPersistenceBinding(generation=${attemptHandle.generation})"
}

sealed interface PhotosBridgeAuthPayload {
    data class TwoFactorChallenge(
        val region: PhotosRegion,
        val attemptHandle: PhotosAuthAttemptHandle,
    ) : PhotosBridgeAuthPayload

    data class Authenticated(
        val region: PhotosRegion,
        val ownerId: String,
        val generation: Long,
        val displayLabel: String?,
        val isSyntheticFixture: Boolean = false,
        val initialPersistence: PhotosInitialPersistenceBinding? = null,
    ) : PhotosBridgeAuthPayload {
        init {
            if (initialPersistence != null) {
                require(initialPersistence.attemptHandle.ownerId == ownerId) {
                    "Initial persistence attempt ownerId must match authenticated ownerId"
                }
            }
        }
    }
}

sealed interface PhotosBridgeLibraryPayload {
    data object Disconnected : PhotosBridgeLibraryPayload
    data object Empty : PhotosBridgeLibraryPayload
    data class Ready(
        val ownerId: String,
        val generation: Long,
        val snapshot: PhotosLibrarySnapshot,
    ) : PhotosBridgeLibraryPayload

    data class Offline(
        val ownerId: String,
        val generation: Long,
        val cachedSnapshot: PhotosLibrarySnapshot?,
    ) : PhotosBridgeLibraryPayload
}

/**
 * Owner/session-bound media staging lease aligned with Rust `PublishPermit` semantics.
 *
 * Trusted-layer path isolation per lead decision:
 * - UI never supplies or receives arbitrary filesystem paths (`File`, `Path`, `Uri`, or raw paths).
 * - Lease is strictly bound to `(ownerId, generation)` matching `handle`, and is the single media
 *   staging path (no second media path).
 */
data class PhotosMediaStagingLease(
    val leaseId: String,
    val ownerId: String,
    val generation: Long,
    val handle: PhotosMediaHandle,
) {
    init {
        require(leaseId.isNotBlank()) { "Media staging leaseId must not be blank" }
        require(ownerId.isNotBlank()) { "Media staging ownerId must not be blank" }
        require(generation >= 0L) { "Media staging generation must be non-negative" }
        require(handle.ownerId == ownerId) { "Media handle ownerId must match lease ownerId" }
        require(handle.generation == generation) { "Media handle generation must match lease generation" }
    }

    override fun toString(): String =
        "PhotosMediaStagingLease(generation=$generation, variant=${handle.variant})"
}

/**
 * Outcome of publishing a staged media artifact under the Rust `PublishPermit` + cache validation.
 */
sealed interface PhotosMediaPublishOutcome {
    data class Published(
        val lease: PhotosMediaStagingLease,
        val cacheKey: String,
        val sizeBytes: Long,
    ) : PhotosMediaPublishOutcome

    data class PermitRevoked(
        val ownerId: String,
        val generation: Long,
    ) : PhotosMediaPublishOutcome

    data object ValidationFailed : PhotosMediaPublishOutcome
}

/**
 * Narrow interface awaiting the Secure Storage agent's finalized cold-start cleanup gate contract.
 *
 * Aligns with both `ColdStartCleanupGate` / `SessionStore` and the draft JNI `SessionStateKind`
 * vocabulary (`SignedOut`, `Active`, `Expired`, `LoggedOut`, `CleanupPending`) without coupling
 * `:photos` to internal `:secure-storage` types while cross-agent contracts are still being aligned.
 * All methods are blocking I/O and must be called off the UI thread.
 */
interface PhotosSessionCleanupPort {
    val isWired: Boolean

    fun inspectSessionStateKind(): PhotosBridgeSessionStateKind

    fun inspectStartupCleanupState(): PhotosStartupStorageState = when (inspectSessionStateKind()) {
        PhotosBridgeSessionStateKind.SignedOut,
        PhotosBridgeSessionStateKind.LoggedOut,
        -> PhotosStartupStorageState.Clean

        PhotosBridgeSessionStateKind.Active,
        PhotosBridgeSessionStateKind.Expired,
        -> PhotosStartupStorageState.RequiresCleanup

        PhotosBridgeSessionStateKind.CleanupPending -> PhotosStartupStorageState.Uncertain
    }

    fun executeDurableCleanup(): PhotosCleanupOutcome
}

/**
 * Narrow interface awaiting the JNI bridge agent's finalized `JniBridgeClient` contract.
 *
 * Contract alignment:
 * - Returns [PhotosBridgeResult] (`Success` / `CommittedAfterCancel` / `Failure`).
 * - Uses opaque [PhotosAuthAttemptHandle] (`owner + attempt + generation`) for 2FA and cancellation.
 * - Uses opaque [PhotosMediaHandle] (`owner + generation + token + variant`) for read-only media
 *   fetches and NEVER accepts any filesystem path / `File` / `Path` / `Uri` from UI.
 * - Reports [PhotosBridgeSessionStateKind] (`SignedOut`, `Active`, `Expired`, `LoggedOut`,
 *   `CleanupPending`).
 * - Strictly read-only Photos scope (no upload, modify, trash, restore, or export).
 */
interface PhotosNativeBridgePort {
    val isWired: Boolean

    fun currentSessionStateKind(): PhotosBridgeSessionStateKind

    suspend fun beginSignIn(
        region: PhotosRegion,
        accountIdentifier: String,
        password: String,
    ): PhotosBridgeResult<PhotosBridgeAuthPayload>

    suspend fun submitTwoFactorCode(
        region: PhotosRegion,
        attemptHandle: PhotosAuthAttemptHandle,
        code: String,
    ): PhotosBridgeResult<PhotosBridgeAuthPayload>

    suspend fun cancelSignIn(attemptHandle: PhotosAuthAttemptHandle?): PhotosBridgeResult<Unit>

    suspend fun signOut(
        expectedOwnerId: String?,
        expectedGeneration: Long?,
    ): PhotosBridgeResult<Unit>

    suspend fun loadReadOnlyLibrary(
        region: PhotosRegion,
        expectedOwnerId: String,
        expectedGeneration: Long,
        onProgress: (Float?) -> Unit,
    ): PhotosBridgeResult<PhotosBridgeLibraryPayload>

    /**
     * Acquires an owner/session-bound staging lease for an opaque [handle].
     * Single media path; never accepts caller-supplied filesystem paths.
     */
    suspend fun acquireMediaStagingLease(
        handle: PhotosMediaHandle,
    ): PhotosBridgeResult<PhotosMediaStagingLease>

    /**
     * Commits a staged media artifact under the Rust `PublishPermit` with cache validation.
     * Fails closed with [PhotosMediaPublishOutcome.PermitRevoked] if the session generation rotated.
     */
    suspend fun publishStagedMediaWithPermit(
        lease: PhotosMediaStagingLease,
    ): PhotosBridgeResult<PhotosMediaPublishOutcome>

    /**
     * Releases an uncommitted or cancelled staging lease inside the trusted native/storage layer.
     */
    suspend fun releaseMediaStagingLease(
        lease: PhotosMediaStagingLease,
    ): PhotosBridgeResult<Unit>
}

/**
 * Fail-closed placeholder for the Secure Storage port until the shared contract passes review.
 */
data object UnwiredPhotosSessionCleanupPort : PhotosSessionCleanupPort {
    override val isWired: Boolean = false

    override fun inspectSessionStateKind(): PhotosBridgeSessionStateKind =
        PhotosBridgeSessionStateKind.SignedOut

    override fun executeDurableCleanup(): PhotosCleanupOutcome =
        PhotosCleanupOutcome.ConfirmedClean
}

/**
 * Fail-closed placeholder for the JNI bridge port until the native Rust bridge passes review.
 * Never performs network requests, never accepts fake login, and never claims bridge readiness.
 */
data object UnwiredPhotosNativeBridgePort : PhotosNativeBridgePort {
    override val isWired: Boolean = false

    override fun currentSessionStateKind(): PhotosBridgeSessionStateKind =
        PhotosBridgeSessionStateKind.SignedOut

    override suspend fun beginSignIn(
        region: PhotosRegion,
        accountIdentifier: String,
        password: String,
    ): PhotosBridgeResult<PhotosBridgeAuthPayload> =
        PhotosBridgeResult.Failure(
            errorCode = PhotosErrorCode.BackendUnavailable,
            sessionStateKind = PhotosBridgeSessionStateKind.SignedOut,
        )

    override suspend fun submitTwoFactorCode(
        region: PhotosRegion,
        attemptHandle: PhotosAuthAttemptHandle,
        code: String,
    ): PhotosBridgeResult<PhotosBridgeAuthPayload> =
        PhotosBridgeResult.Failure(
            errorCode = PhotosErrorCode.BackendUnavailable,
            sessionStateKind = PhotosBridgeSessionStateKind.SignedOut,
        )

    override suspend fun cancelSignIn(attemptHandle: PhotosAuthAttemptHandle?): PhotosBridgeResult<Unit> =
        PhotosBridgeResult.Success(Unit)

    override suspend fun signOut(
        expectedOwnerId: String?,
        expectedGeneration: Long?,
    ): PhotosBridgeResult<Unit> = PhotosBridgeResult.Success(Unit)

    override suspend fun loadReadOnlyLibrary(
        region: PhotosRegion,
        expectedOwnerId: String,
        expectedGeneration: Long,
        onProgress: (Float?) -> Unit,
    ): PhotosBridgeResult<PhotosBridgeLibraryPayload> =
        PhotosBridgeResult.Success(PhotosBridgeLibraryPayload.Disconnected)

    override suspend fun acquireMediaStagingLease(
        handle: PhotosMediaHandle,
    ): PhotosBridgeResult<PhotosMediaStagingLease> =
        PhotosBridgeResult.Failure(
            errorCode = PhotosErrorCode.BackendUnavailable,
            sessionStateKind = PhotosBridgeSessionStateKind.SignedOut,
        )

    override suspend fun publishStagedMediaWithPermit(
        lease: PhotosMediaStagingLease,
    ): PhotosBridgeResult<PhotosMediaPublishOutcome> =
        PhotosBridgeResult.Failure(
            errorCode = PhotosErrorCode.BackendUnavailable,
            sessionStateKind = PhotosBridgeSessionStateKind.SignedOut,
        )

    override suspend fun releaseMediaStagingLease(
        lease: PhotosMediaStagingLease,
    ): PhotosBridgeResult<Unit> = PhotosBridgeResult.Success(Unit)
}

/**
 * Canonical fail-closed disconnected backend constructor shared by `offlineRelease` and unwired
 * `live` (`liveDebug` / `liveRelease`) variants, testable directly under AGP debug unit-test tasks.
 */
object DisconnectedReleasePhotosBackendFactory {
    fun create(): PhotosBackendGateway = PhotosIntegrationBridgeAdapter(
        nativeBridge = UnwiredPhotosNativeBridgePort,
        sessionCleanup = UnwiredPhotosSessionCleanupPort,
    )
}

/**
 * Adapts the narrow [PhotosNativeBridgePort] and [PhotosSessionCleanupPort] into
 * [PhotosBackendGateway].
 *
 * Enforces the integration gate: sign-in and library operations remain fail-closed unless BOTH
 * the native JNI port and the secure cleanup port report [isWired] == true.
 * Maps [PhotosBridgeResult.CommittedAfterCancel] and [PhotosBridgeSessionStateKind] explicitly.
 */
class PhotosIntegrationBridgeAdapter(
    private val nativeBridge: PhotosNativeBridgePort,
    private val sessionCleanup: PhotosSessionCleanupPort,
) : PhotosBackendGateway {

    override val isSignInSupported: Boolean
        get() = nativeBridge.isWired && sessionCleanup.isWired

    override val isDebugFixtureBackend: Boolean = false

    override fun inspectStartupStorageState(): PhotosStartupStorageState {
        if (nativeBridge.isWired &&
            nativeBridge.currentSessionStateKind() == PhotosBridgeSessionStateKind.CleanupPending
        ) {
            return PhotosStartupStorageState.Uncertain
        }
        return sessionCleanup.inspectStartupCleanupState()
    }

    override fun clearPreviousSessionArtifacts(): PhotosCleanupOutcome =
        sessionCleanup.executeDurableCleanup()

    override suspend fun beginSignIn(
        region: PhotosRegion,
        accountIdentifier: String,
        password: String,
    ): PhotosAuthStepResult {
        if (!isSignInSupported) {
            return PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)
        }
        return mapAuthResult(nativeBridge.beginSignIn(region, accountIdentifier, password))
    }

    override suspend fun submitTwoFactorCode(
        region: PhotosRegion,
        attemptHandle: PhotosAuthAttemptHandle,
        code: String,
    ): PhotosAuthStepResult {
        if (!isSignInSupported) {
            return PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)
        }
        return mapAuthResult(nativeBridge.submitTwoFactorCode(region, attemptHandle, code))
    }

    override suspend fun cancelSignIn(attemptHandle: PhotosAuthAttemptHandle?) {
        if (!isSignInSupported) return
        nativeBridge.cancelSignIn(attemptHandle)
    }

    override suspend fun signOut(
        expectedOwnerId: String?,
        expectedGeneration: Long?,
    ) {
        if (!nativeBridge.isWired) return
        nativeBridge.signOut(expectedOwnerId, expectedGeneration)
    }

    override suspend fun loadLibrary(
        region: PhotosRegion,
        expectedOwnerId: String,
        expectedGeneration: Long,
        onProgress: (Float?) -> Unit,
    ): PhotosLibraryLoadResult {
        if (!isSignInSupported) {
            return PhotosLibraryLoadResult.Disconnected
        }
        return when (
            val result = nativeBridge.loadReadOnlyLibrary(
                region = region,
                expectedOwnerId = expectedOwnerId,
                expectedGeneration = expectedGeneration,
                onProgress = onProgress,
            )
        ) {
            is PhotosBridgeResult.Success -> mapLibraryPayload(result.value)
            is PhotosBridgeResult.CommittedAfterCancel -> mapLibraryPayload(result.committedValue)
            is PhotosBridgeResult.Failure -> when {
                result.sessionStateKind == PhotosBridgeSessionStateKind.CleanupPending ||
                    result.errorCode == PhotosErrorCode.CommitUncertain ->
                    PhotosLibraryLoadResult.CommitUncertain

                result.sessionStateKind == PhotosBridgeSessionStateKind.Expired ||
                    result.errorCode == PhotosErrorCode.SessionExpired ->
                    PhotosLibraryLoadResult.SessionExpired

                result.sessionStateKind == PhotosBridgeSessionStateKind.SignedOut ||
                    result.sessionStateKind == PhotosBridgeSessionStateKind.LoggedOut ->
                    PhotosLibraryLoadResult.Disconnected

                else -> PhotosLibraryLoadResult.Failure(result.errorCode)
            }
        }
    }

    private fun mapAuthResult(result: PhotosBridgeResult<PhotosBridgeAuthPayload>): PhotosAuthStepResult =
        when (result) {
            is PhotosBridgeResult.Success -> when (val payload = result.value) {
                is PhotosBridgeAuthPayload.TwoFactorChallenge ->
                    PhotosAuthStepResult.TwoFactorChallenge(
                        region = payload.region,
                        attemptHandle = payload.attemptHandle,
                    )

                is PhotosBridgeAuthPayload.Authenticated ->
                    PhotosAuthStepResult.Authenticated(
                        region = payload.region,
                        ownerId = payload.ownerId,
                        generation = payload.generation,
                        displayLabel = payload.displayLabel,
                        isSyntheticFixture = payload.isSyntheticFixture,
                    )
            }

            is PhotosBridgeResult.CommittedAfterCancel -> when (val payload = result.committedValue) {
                is PhotosBridgeAuthPayload.Authenticated ->
                    PhotosAuthStepResult.CommittedAfterCancel(
                        region = payload.region,
                        ownerId = payload.ownerId,
                        generation = payload.generation,
                        displayLabel = payload.displayLabel,
                        isSyntheticFixture = payload.isSyntheticFixture,
                    )

                is PhotosBridgeAuthPayload.TwoFactorChallenge ->
                    PhotosAuthStepResult.Failure(PhotosErrorCode.Cancelled)
            }

            is PhotosBridgeResult.Failure -> when {
                result.sessionStateKind == PhotosBridgeSessionStateKind.CleanupPending ||
                    result.errorCode == PhotosErrorCode.CommitUncertain ->
                    PhotosAuthStepResult.CommitUncertain

                result.sessionStateKind == PhotosBridgeSessionStateKind.Expired ->
                    PhotosAuthStepResult.Failure(PhotosErrorCode.SessionExpired)

                else -> PhotosAuthStepResult.Failure(result.errorCode)
            }
        }

    private fun mapLibraryPayload(payload: PhotosBridgeLibraryPayload): PhotosLibraryLoadResult =
        when (payload) {
            is PhotosBridgeLibraryPayload.Disconnected -> PhotosLibraryLoadResult.Disconnected
            is PhotosBridgeLibraryPayload.Empty -> PhotosLibraryLoadResult.Empty
            is PhotosBridgeLibraryPayload.Ready -> PhotosLibraryLoadResult.Success(
                ownerId = payload.ownerId,
                generation = payload.generation,
                snapshot = payload.snapshot,
            )

            is PhotosBridgeLibraryPayload.Offline -> PhotosLibraryLoadResult.Offline(
                ownerId = payload.ownerId,
                generation = payload.generation,
                cachedSnapshot = payload.cachedSnapshot,
            )
        }
}
