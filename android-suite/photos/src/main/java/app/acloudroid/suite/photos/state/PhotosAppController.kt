package app.acloudroid.suite.photos.state

import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteThemeMode
import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosBackendGateway
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.model.PhotosAlbum
import app.acloudroid.suite.photos.model.PhotosAuthAttemptHandle
import app.acloudroid.suite.photos.model.PhotosCleanupOutcome
import app.acloudroid.suite.photos.model.PhotosCleanupReason
import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosDestination
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosLibraryState
import app.acloudroid.suite.photos.model.PhotosMediaFilter
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosMediaType
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.model.PhotosSessionState
import app.acloudroid.suite.photos.model.PhotosStartupStorageState
import app.acloudroid.suite.photos.model.PhotosStatusBanner
import app.acloudroid.suite.photos.model.PhotosUiState
import app.acloudroid.suite.photos.model.PhotosViewerState
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Pure Kotlin state machine coordinating Photos navigation, consent, region, auth/2FA,
 * fail-closed cold-start verification and logout teardown, cancellable read-only library loading,
 * album browsing, media viewing, and sandbox cache stats.
 *
 * Concurrency, isolation & off-UI invariants:
 * - All blocking filesystem, storage-probe, and cleanup operations execute exclusively on
 *   [ioDispatcher] (never on the UI/Main thread).
 * - Cold start begins in fail-closed [PhotosSessionState.Initializing] and verifies storage/cache
 *   cleanliness off-UI without ever auto-restoring a session.
 * - Every session lifecycle transition advances [sessionEpoch], every 2FA challenge carries an
 *   opaque [PhotosAuthAttemptHandle] (`owner + attempt + generation`), and every authenticated
 *   session/library operation is bound to its `(ownerId, generation)`.
 * - Commit-point cancellation semantics: if an auth operation crosses the irreversible commit
 *   point and returns [PhotosAuthStepResult.Authenticated] after UI cancellation, the controller
 *   executes generation-scoped post-commit `signOut(generation)` + cleanup rather than leaving an
 *   orphaned active backend session.
 * - [PhotosAuthStepResult.CommitUncertain] and [PhotosLibraryLoadResult.CommitUncertain] fail
 *   closed into [PhotosSessionState.CleanupPending] until verified cleanup succeeds.
 * - Sign-in is blocked while [PhotosSessionState.Initializing], [PhotosSessionState.LoggingOut],
 *   or [PhotosSessionState.CleanupPending] is active.
 * - Credentials and 2FA codes are never stored in [PhotosUiState] or saved instance state.
 * - First APK scope: strictly read-only, zero SAF/export, zero cloud mutations, zero telemetry.
 */
class PhotosAppController(
    private val scope: CoroutineScope,
    private val backend: PhotosBackendGateway,
    private val cache: PhotosSandboxCache,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val _uiState = MutableStateFlow(
        PhotosUiState(
            session = PhotosSessionState.Initializing,
            library = PhotosLibraryState.Disconnected,
            isDebugFixtureBackend = backend.isDebugFixtureBackend,
        ),
    )
    val uiState: StateFlow<PhotosUiState> = _uiState.asStateFlow()

    private val stateLock = Any()
    private var sessionEpoch: Long = 0L
    private var nextOpId: Long = 0L
    private var activeAuthOpId: Long = 0L
    private var activeLoadOpId: Long = 0L
    private var activeLogoutOpId: Long = 0L
    private var activeCleanupOpId: Long = 0L

    private var activeLoadJob: Job? = null
    private var activeAuthJob: Job? = null
    private var activeLogoutJob: Job? = null
    private var activeCleanupJob: Job? = null

    init {
        runColdStartVerification()
    }

    private fun runColdStartVerification() {
        val (epoch, cleanupOpId) = synchronized(stateLock) {
            val opId = ++nextOpId
            activeCleanupOpId = opId
            sessionEpoch to opId
        }

        val job = scope.launch {
            val evaluated = withContext(ioDispatcher) {
                evaluateColdStartOnIo(backend = backend, cache = cache)
            }
            synchronized(stateLock) {
                if (epoch != sessionEpoch || cleanupOpId != activeCleanupOpId) return@launch
                activeCleanupOpId = 0L
                activeCleanupJob = null
                _uiState.update { current ->
                    current.copy(
                        session = evaluated.session,
                        library = PhotosLibraryState.Disconnected,
                        authError = evaluated.authError,
                        cacheStats = evaluated.cacheStats,
                        isDebugFixtureBackend = backend.isDebugFixtureBackend,
                    )
                }
            }
        }
        synchronized(stateLock) {
            if (epoch == sessionEpoch && cleanupOpId == activeCleanupOpId) {
                activeCleanupJob = job
            }
        }
    }

    fun selectDestination(destination: PhotosDestination) {
        _uiState.update { current ->
            current.copy(
                selectedDestination = destination,
                activeAlbumId = if (destination == PhotosDestination.Albums) current.activeAlbumId else null,
                selectionMode = if (destination == PhotosDestination.Gallery) current.selectionMode else false,
                selectedMediaIds = if (destination == PhotosDestination.Gallery) current.selectedMediaIds else emptySet(),
            )
        }
    }

    fun selectFilter(filter: PhotosMediaFilter) {
        _uiState.update { it.copy(selectedFilter = filter) }
    }

    fun setConsentGranted(granted: Boolean) {
        _uiState.update { current ->
            current.copy(
                consentGranted = granted,
                authError = if (granted && current.authError == PhotosErrorCode.ConsentRequired) {
                    null
                } else {
                    current.authError
                },
            )
        }
    }

    fun selectRegion(region: PhotosRegion) {
        _uiState.update { current ->
            when (current.session) {
                is PhotosSessionState.Initializing,
                is PhotosSessionState.SignedIn,
                is PhotosSessionState.LoggingOut,
                is PhotosSessionState.CleanupPending,
                -> current

                else -> current.copy(selectedRegion = region, authError = null)
            }
        }
    }

    fun setThemeMode(themeMode: SuiteThemeMode) {
        _uiState.update { it.copy(appearance = it.appearance.copy(themeMode = themeMode)) }
    }

    fun setDynamicColor(enabled: Boolean) {
        _uiState.update { it.copy(appearance = it.appearance.copy(dynamicColor = enabled)) }
    }

    fun setContrastMode(contrastMode: SuiteContrastMode) {
        _uiState.update { it.copy(appearance = it.appearance.copy(contrastMode = contrastMode)) }
    }

    fun dismissBanner() {
        _uiState.update { it.copy(statusBanner = null) }
    }

    fun selectDebugScenario(scenario: PhotosDebugScenario) {
        if (!backend.isDebugFixtureBackend) return
        backend.setDebugScenario(scenario)
        _uiState.update { it.copy(debugScenario = scenario, statusBanner = null) }
        if (_uiState.value.session is PhotosSessionState.SignedIn) {
            refreshLibrary()
        }
    }

    fun startSignIn(accountIdentifier: String, password: String) {
        val current = _uiState.value
        when (current.session) {
            is PhotosSessionState.Initializing -> {
                _uiState.update { it.copy(authError = PhotosErrorCode.StartupStorageUncertain) }
                return
            }

            is PhotosSessionState.LoggingOut -> {
                _uiState.update { it.copy(authError = PhotosErrorCode.LogoutInProgress) }
                return
            }

            is PhotosSessionState.CleanupPending -> {
                val error = cleanupErrorForReason(current.session.reason)
                _uiState.update { it.copy(authError = error) }
                return
            }

            is PhotosSessionState.SignedIn -> return
            else -> Unit
        }

        if (!current.consentGranted) {
            _uiState.update { it.copy(authError = PhotosErrorCode.ConsentRequired) }
            return
        }
        if (!backend.isSignInSupported) {
            _uiState.update {
                it.copy(
                    session = PhotosSessionState.Disconnected,
                    library = PhotosLibraryState.Disconnected,
                    authError = PhotosErrorCode.BackendUnavailable,
                )
            }
            return
        }
        if (accountIdentifier.isBlank() || password.isBlank()) {
            _uiState.update { it.copy(authError = PhotosErrorCode.InvalidCredentials) }
            return
        }

        val (epoch, opId, jobToCancel) = synchronized(stateLock) {
            sessionEpoch += 1L
            val newOpId = ++nextOpId
            activeAuthOpId = newOpId
            activeLoadOpId = 0L
            val previousAuth = activeAuthJob
            Triple(sessionEpoch, newOpId, previousAuth)
        }
        jobToCancel?.cancel()

        val region = current.selectedRegion
        _uiState.update {
            it.copy(
                session = PhotosSessionState.Authenticating,
                authError = null,
                statusBanner = null,
            )
        }

        val job = scope.launch(ioDispatcher) {
            try {
                val result = backend.beginSignIn(region, accountIdentifier, password)
                handleAuthResult(
                    epoch = epoch,
                    opId = opId,
                    fallbackState = PhotosSessionState.Disconnected,
                    result = result,
                )
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentAuthLocked(epoch, opId)) {
                        activeAuthOpId = 0L
                        _uiState.update {
                            it.copy(
                                session = PhotosSessionState.Disconnected,
                                authError = null,
                                statusBanner = PhotosStatusBanner.Cancelled,
                            )
                        }
                    }
                }
                throw cancelled
            } catch (_: Throwable) {
                synchronized(stateLock) {
                    if (isCurrentAuthLocked(epoch, opId)) {
                        activeAuthOpId = 0L
                        _uiState.update {
                            it.copy(
                                session = PhotosSessionState.Disconnected,
                                authError = PhotosErrorCode.LoadFailed,
                            )
                        }
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (isCurrentAuthLocked(epoch, opId)) {
                activeAuthJob = job
            }
        }
    }

    fun submitTwoFactorCode(code: String) {
        val session = _uiState.value.session
        val challenge = when (session) {
            is PhotosSessionState.TwoFactorRequired -> session
            else -> return
        }
        if (!backend.isSignInSupported) {
            _uiState.update {
                it.copy(
                    session = PhotosSessionState.Disconnected,
                    authError = PhotosErrorCode.BackendUnavailable,
                )
            }
            return
        }
        val trimmed = code.trim()
        if (trimmed.length != 6 || !trimmed.all { it.isDigit() }) {
            _uiState.update { it.copy(authError = PhotosErrorCode.InvalidTwoFactorCode) }
            return
        }

        val (epoch, opId, jobToCancel) = synchronized(stateLock) {
            val newOpId = ++nextOpId
            activeAuthOpId = newOpId
            val previousAuth = activeAuthJob
            Triple(sessionEpoch, newOpId, previousAuth)
        }
        jobToCancel?.cancel()

        _uiState.update {
            it.copy(
                session = PhotosSessionState.VerifyingTwoFactor(
                    region = challenge.region,
                    attemptHandle = challenge.attemptHandle,
                ),
                authError = null,
                statusBanner = null,
            )
        }

        val job = scope.launch(ioDispatcher) {
            try {
                val result = backend.submitTwoFactorCode(challenge.region, challenge.attemptHandle, trimmed)
                handleAuthResult(
                    epoch = epoch,
                    opId = opId,
                    fallbackState = PhotosSessionState.TwoFactorRequired(
                        region = challenge.region,
                        attemptHandle = challenge.attemptHandle,
                    ),
                    result = result,
                )
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentAuthLocked(epoch, opId)) {
                        activeAuthOpId = 0L
                        _uiState.update {
                            it.copy(
                                session = PhotosSessionState.Disconnected,
                                authError = null,
                                statusBanner = PhotosStatusBanner.Cancelled,
                            )
                        }
                    }
                }
                throw cancelled
            } catch (_: Throwable) {
                synchronized(stateLock) {
                    if (isCurrentAuthLocked(epoch, opId)) {
                        activeAuthOpId = 0L
                        _uiState.update {
                            it.copy(
                                session = PhotosSessionState.TwoFactorRequired(
                                    region = challenge.region,
                                    attemptHandle = challenge.attemptHandle,
                                ),
                                authError = PhotosErrorCode.LoadFailed,
                            )
                        }
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (isCurrentAuthLocked(epoch, opId)) {
                activeAuthJob = job
            }
        }
    }

    private suspend fun handleAuthResult(
        epoch: Long,
        opId: Long,
        fallbackState: PhotosSessionState,
        result: PhotosAuthStepResult,
    ) {
        var shouldRefresh = false
        var committedToTearDown: Pair<String, Long>? = null
        var enterCommitUncertain = false

        synchronized(stateLock) {
            val isCurrent = isCurrentAuthLocked(epoch, opId)
            if (!isCurrent) {
                // Commit-point cancellation semantics: if an auth operation already crossed the
                // irreversible commit point and returned Authenticated or CommittedAfterCancel
                // after UI cancelled or rotated epoch, never silently drop it — explicitly invoke
                // owner+generation-scoped signOut + cleanup.
                when (result) {
                    is PhotosAuthStepResult.Authenticated -> {
                        committedToTearDown = result.ownerId to result.generation
                    }

                    is PhotosAuthStepResult.CommittedAfterCancel -> {
                        committedToTearDown = result.ownerId to result.generation
                    }

                    is PhotosAuthStepResult.CommitUncertain -> {
                        val cur = _uiState.value.session
                        if (cur !is PhotosSessionState.SignedIn) {
                            enterCommitUncertain = true
                        }
                    }

                    else -> Unit
                }
                return@synchronized
            }

            activeAuthOpId = 0L
            when (result) {
                is PhotosAuthStepResult.TwoFactorChallenge -> {
                    _uiState.update {
                        it.copy(
                            session = PhotosSessionState.TwoFactorRequired(
                                region = result.region,
                                attemptHandle = result.attemptHandle,
                            ),
                            authError = null,
                        )
                    }
                }

                is PhotosAuthStepResult.Authenticated -> {
                    _uiState.update {
                        it.copy(
                            session = PhotosSessionState.SignedIn(
                                region = result.region,
                                ownerId = result.ownerId,
                                generation = result.generation,
                                displayLabel = result.displayLabel,
                                isSyntheticFixture = result.isSyntheticFixture,
                            ),
                            authError = null,
                        )
                    }
                    shouldRefresh = true
                }

                is PhotosAuthStepResult.CommittedAfterCancel -> {
                    // Explicit BridgeResult.CommittedAfterCancel: user/bridge cancellation raced
                    // with commit; fail closed by explicitly clearing/logging out the committed
                    // session rather than silently dropping it.
                    sessionEpoch += 1L
                    committedToTearDown = result.ownerId to result.generation
                    _uiState.update {
                        it.copy(
                            session = PhotosSessionState.LoggingOut,
                            library = PhotosLibraryState.Disconnected,
                            authError = null,
                            statusBanner = PhotosStatusBanner.Cancelled,
                        )
                    }
                }

                is PhotosAuthStepResult.CommitUncertain -> {
                    enterCommitUncertain = true
                }

                is PhotosAuthStepResult.Failure -> {
                    val nextSession = if (result.errorCode == PhotosErrorCode.StaleAuthAttempt ||
                        result.errorCode == PhotosErrorCode.SessionExpired
                    ) {
                        PhotosSessionState.Disconnected
                    } else {
                        fallbackState
                    }
                    _uiState.update {
                        it.copy(
                            session = nextSession,
                            authError = result.errorCode,
                        )
                    }
                }
            }
        }

        if (committedToTearDown != null) {
            val (ownerId, generation) = committedToTearDown!!
            tearDownCancelledCommit(committedOwnerId = ownerId, committedGeneration = generation)
            return
        }
        if (enterCommitUncertain) {
            transitionToCommitUncertain()
            return
        }
        if (shouldRefresh) {
            refreshLibrary()
        }
    }

    private suspend fun tearDownCancelledCommit(
        committedOwnerId: String,
        committedGeneration: Long,
    ) {
        withContext(NonCancellable + ioDispatcher) {
            runCatching {
                backend.signOut(
                    expectedOwnerId = committedOwnerId,
                    expectedGeneration = committedGeneration,
                )
            }
            val currentSession = _uiState.value.session
            // Only clear local cache and transition Disconnected/CleanupPending if no newer active session owns it.
            if (currentSession !is PhotosSessionState.SignedIn) {
                val artifactOutcome = runCatching { backend.clearPreviousSessionArtifacts() }
                    .getOrElse { PhotosCleanupOutcome.Uncertain }
                val cacheClean = cache.clearAll() &&
                    cache.stats().fileCount == 0 &&
                    cache.orphanTempFileCount() == 0
                val stats = cache.stats()
                synchronized(stateLock) {
                    if (_uiState.value.session !is PhotosSessionState.SignedIn) {
                        if (artifactOutcome != PhotosCleanupOutcome.ConfirmedClean || !cacheClean) {
                            _uiState.update {
                                it.copy(
                                    session = PhotosSessionState.CleanupPending(
                                        reason = PhotosCleanupReason.LogoutCleanupFailed,
                                    ),
                                    library = PhotosLibraryState.Disconnected,
                                    authError = PhotosErrorCode.CleanupFailed,
                                    cacheStats = stats,
                                )
                            }
                        } else {
                            _uiState.update {
                                it.copy(
                                    session = PhotosSessionState.Disconnected,
                                    library = PhotosLibraryState.Disconnected,
                                    cacheStats = stats,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    private suspend fun transitionToCommitUncertain() {
        val jobsToCancel = synchronized(stateLock) {
            sessionEpoch += 1L
            activeAuthOpId = 0L
            activeLoadOpId = 0L
            val toCancel = listOfNotNull(activeLoadJob, activeAuthJob)
            activeLoadJob = null
            activeAuthJob = null
            toCancel
        }
        jobsToCancel.forEach { it.cancel() }

        val stats = withContext(NonCancellable + ioDispatcher) {
            cache.clearAll()
            cache.stats()
        }
        synchronized(stateLock) {
            _uiState.update {
                it.copy(
                    session = PhotosSessionState.CleanupPending(
                        reason = PhotosCleanupReason.CommitUncertain,
                    ),
                    library = PhotosLibraryState.Disconnected,
                    selectedMediaIds = emptySet(),
                    selectionMode = false,
                    activeAlbumId = null,
                    viewer = null,
                    authError = PhotosErrorCode.CommitUncertain,
                    cacheStats = stats,
                    statusBanner = null,
                )
            }
        }
    }

    fun cancelActiveAuth() {
        val (jobToCancel, shouldUpdate, pendingAttemptHandle) = synchronized(stateLock) {
            val currentSession = _uiState.value.session
            val attemptHandle = when (currentSession) {
                is PhotosSessionState.TwoFactorRequired -> currentSession.attemptHandle
                is PhotosSessionState.VerifyingTwoFactor -> currentSession.attemptHandle
                else -> null
            }
            val isCancellableState = currentSession is PhotosSessionState.Authenticating ||
                currentSession is PhotosSessionState.TwoFactorRequired ||
                currentSession is PhotosSessionState.VerifyingTwoFactor
            val job = activeAuthJob
            activeAuthJob = null
            activeAuthOpId = 0L
            if (isCancellableState) {
                sessionEpoch += 1L
            }
            Triple(job, isCancellableState || job?.isActive == true, attemptHandle)
        }
        jobToCancel?.cancel()
        if (pendingAttemptHandle != null) {
            scope.launch {
                withContext(ioDispatcher) {
                    runCatching { backend.cancelSignIn(pendingAttemptHandle) }
                }
            }
        }
        if (shouldUpdate) {
            _uiState.update { current ->
                if (current.session is PhotosSessionState.Initializing ||
                    current.session is PhotosSessionState.LoggingOut ||
                    current.session is PhotosSessionState.CleanupPending
                ) {
                    current
                } else {
                    current.copy(
                        session = PhotosSessionState.Disconnected,
                        authError = null,
                        statusBanner = PhotosStatusBanner.Cancelled,
                    )
                }
            }
        }
    }

    fun requestLogout() {
        if (_uiState.value.session is PhotosSessionState.SignedIn) {
            _uiState.update { it.copy(showLogoutDialog = true) }
        }
    }

    fun dismissLogoutDialog() {
        _uiState.update { it.copy(showLogoutDialog = false) }
    }

    fun confirmLogout() {
        val currentSession = _uiState.value.session
        if (currentSession is PhotosSessionState.LoggingOut ||
            currentSession is PhotosSessionState.Initializing
        ) {
            return
        }
        if (currentSession is PhotosSessionState.CleanupPending) {
            retryLogoutCleanup()
            return
        }

        val signedIn = currentSession as? PhotosSessionState.SignedIn
        val currentOwnerId = signedIn?.ownerId
        val currentGeneration = signedIn?.generation
        val (epoch, logoutOpId, jobsToCancel) = synchronized(stateLock) {
            sessionEpoch += 1L
            activeAuthOpId = 0L
            activeLoadOpId = 0L
            val newLogoutOpId = ++nextOpId
            activeLogoutOpId = newLogoutOpId

            val toCancel = listOfNotNull(activeLoadJob, activeAuthJob, activeLogoutJob)
            activeLoadJob = null
            activeAuthJob = null
            activeLogoutJob = null
            Triple(sessionEpoch, newLogoutOpId, toCancel)
        }
        jobsToCancel.forEach { it.cancel() }

        // Fail-closed immediately on UI state without blocking the UI thread; perform all cache
        // and storage cleanup on ioDispatcher before leaving LoggingOut.
        _uiState.update {
            it.copy(
                session = PhotosSessionState.LoggingOut,
                library = PhotosLibraryState.Disconnected,
                selectedMediaIds = emptySet(),
                selectionMode = false,
                activeAlbumId = null,
                viewer = null,
                authError = null,
                showLogoutDialog = false,
                statusBanner = null,
            )
        }

        val job = scope.launch {
            withContext(ioDispatcher) {
                cache.clearAll()
                val wipedStats = cache.stats()
                synchronized(stateLock) {
                    if (isCurrentLogoutLocked(epoch, logoutOpId)) {
                        _uiState.update { it.copy(cacheStats = wipedStats) }
                    }
                }
            }

            try {
                withContext(ioDispatcher) {
                    backend.signOut(
                        expectedOwnerId = currentOwnerId,
                        expectedGeneration = currentGeneration,
                    )
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Throwable) {
                // Fail-closed: proceed to mandatory local cleanup verification even if backend signOut fails.
            }

            val (cleanupSucceeded, finalStats) = withContext(ioDispatcher) {
                val artifactOutcome = runCatching { backend.clearPreviousSessionArtifacts() }
                    .getOrElse { PhotosCleanupOutcome.Uncertain }
                val cacheClean = cache.clearAll() &&
                    cache.stats().fileCount == 0 &&
                    cache.orphanTempFileCount() == 0
                (artifactOutcome == PhotosCleanupOutcome.ConfirmedClean && cacheClean) to cache.stats()
            }

            synchronized(stateLock) {
                if (!isCurrentLogoutLocked(epoch, logoutOpId)) return@launch
                activeLogoutOpId = 0L
                activeLogoutJob = null
                if (cleanupSucceeded) {
                    _uiState.update {
                        it.copy(
                            session = PhotosSessionState.Disconnected,
                            library = PhotosLibraryState.Disconnected,
                            authError = null,
                            cacheStats = finalStats,
                        )
                    }
                } else {
                    _uiState.update {
                        it.copy(
                            session = PhotosSessionState.CleanupPending(
                                reason = PhotosCleanupReason.LogoutCleanupFailed,
                            ),
                            library = PhotosLibraryState.Disconnected,
                            authError = PhotosErrorCode.CleanupFailed,
                            cacheStats = finalStats,
                        )
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (isCurrentLogoutLocked(epoch, logoutOpId)) {
                activeLogoutJob = job
            }
        }
    }

    /**
     * Retries cleanup off the UI thread when cold start, commit uncertainty, or a prior logout
     * left [PhotosSessionState.CleanupPending]. Transitions to [PhotosSessionState.Disconnected]
     * only when both previous session artifacts and local sandbox cache are confirmed clean.
     */
    fun retryLogoutCleanup() {
        val pending = _uiState.value.session as? PhotosSessionState.CleanupPending ?: return
        val (epoch, cleanupOpId) = synchronized(stateLock) {
            if (activeCleanupOpId != 0L) return
            val opId = ++nextOpId
            activeCleanupOpId = opId
            sessionEpoch to opId
        }

        val job = scope.launch {
            val (artifactOutcome, cacheClean, stats) = withContext(ioDispatcher) {
                val outcome = runCatching { backend.clearPreviousSessionArtifacts() }
                    .getOrElse { PhotosCleanupOutcome.Uncertain }
                val clean = cache.clearAll() &&
                    cache.stats().fileCount == 0 &&
                    cache.orphanTempFileCount() == 0
                Triple(outcome, clean, cache.stats())
            }
            val cleanupSucceeded = artifactOutcome == PhotosCleanupOutcome.ConfirmedClean && cacheClean

            synchronized(stateLock) {
                if (epoch != sessionEpoch || cleanupOpId != activeCleanupOpId) return@launch
                activeCleanupOpId = 0L
                activeCleanupJob = null
                if (_uiState.value.session !is PhotosSessionState.CleanupPending) return@launch
                if (cleanupSucceeded) {
                    sessionEpoch += 1L
                    _uiState.update {
                        it.copy(
                            session = PhotosSessionState.Disconnected,
                            library = PhotosLibraryState.Disconnected,
                            authError = null,
                            cacheStats = stats,
                            statusBanner = PhotosStatusBanner.CacheCleared,
                        )
                    }
                } else {
                    val nextReason = when {
                        artifactOutcome == PhotosCleanupOutcome.Uncertain ->
                            PhotosCleanupReason.StartupStorageUncertain

                        else -> pending.reason
                    }
                    _uiState.update {
                        it.copy(
                            session = PhotosSessionState.CleanupPending(reason = nextReason),
                            library = PhotosLibraryState.Disconnected,
                            authError = cleanupErrorForReason(nextReason),
                            cacheStats = stats,
                        )
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (epoch == sessionEpoch && cleanupOpId == activeCleanupOpId) {
                activeCleanupJob = job
            }
        }
    }

    fun refreshLibrary() {
        val session = _uiState.value.session
        if (session !is PhotosSessionState.SignedIn) {
            _uiState.update { it.copy(library = PhotosLibraryState.Disconnected) }
            return
        }

        val expectedOwnerId = session.ownerId
        val expectedGeneration = session.generation
        val (epoch, opId, jobToCancel) = synchronized(stateLock) {
            val newOpId = ++nextOpId
            activeLoadOpId = newOpId
            val previousLoad = activeLoadJob
            Triple(sessionEpoch, newOpId, previousLoad)
        }
        jobToCancel?.cancel()

        _uiState.update {
            it.copy(
                library = PhotosLibraryState.Loading(progress = null),
                statusBanner = null,
            )
        }

        val job = scope.launch {
            try {
                val result = withContext(ioDispatcher) {
                    backend.loadLibrary(
                        region = session.region,
                        expectedOwnerId = expectedOwnerId,
                        expectedGeneration = expectedGeneration,
                        onProgress = { progress ->
                            synchronized(stateLock) {
                                if (!isCurrentLoadLocked(epoch, opId, expectedOwnerId, expectedGeneration)) {
                                    return@synchronized
                                }
                                _uiState.update { current ->
                                    if (current.library is PhotosLibraryState.Loading) {
                                        current.copy(library = PhotosLibraryState.Loading(progress = progress))
                                    } else {
                                        current
                                    }
                                }
                            }
                        },
                    )
                }

                if (result is PhotosLibraryLoadResult.CommitUncertain) {
                    val isCurrent = synchronized(stateLock) {
                        isCurrentLoadLocked(epoch, opId, expectedOwnerId, expectedGeneration)
                    }
                    if (isCurrent) {
                        transitionToCommitUncertain()
                    }
                    return@launch
                }

                if (result is PhotosLibraryLoadResult.SessionExpired) {
                    val isCurrent = synchronized(stateLock) {
                        if (!isCurrentLoadLocked(epoch, opId, expectedOwnerId, expectedGeneration)) {
                            false
                        } else {
                            sessionEpoch += 1L
                            activeLoadOpId = 0L
                            true
                        }
                    }
                    if (isCurrent) {
                        val (cacheClean, stats) = withContext(NonCancellable + ioDispatcher) {
                            val clean = cache.clearAll() &&
                                cache.stats().fileCount == 0 &&
                                cache.orphanTempFileCount() == 0
                            clean to cache.stats()
                        }
                        _uiState.update {
                            it.copy(
                                session = if (cacheClean) {
                                    PhotosSessionState.Disconnected
                                } else {
                                    PhotosSessionState.CleanupPending(PhotosCleanupReason.LogoutCleanupFailed)
                                },
                                library = PhotosLibraryState.Disconnected,
                                selectedMediaIds = emptySet(),
                                selectionMode = false,
                                activeAlbumId = null,
                                viewer = null,
                                authError = if (cacheClean) {
                                    PhotosErrorCode.SessionExpired
                                } else {
                                    PhotosErrorCode.CleanupFailed
                                },
                                cacheStats = stats,
                            )
                        }
                    }
                    return@launch
                }

                val hydratedPair = withContext(ioDispatcher) {
                    val hydrated = when (result) {
                        is PhotosLibraryLoadResult.Success ->
                            if (result.ownerId == expectedOwnerId && result.generation == expectedGeneration) {
                                result.snapshot.withCacheFlags(cache)
                            } else {
                                null
                            }

                        is PhotosLibraryLoadResult.Offline ->
                            if (result.ownerId == expectedOwnerId && result.generation == expectedGeneration) {
                                result.cachedSnapshot?.withCacheFlags(cache)
                            } else {
                                null
                            }

                        else -> null
                    }
                    hydrated to cache.stats()
                }

                var shouldWipeStaleCache = false
                synchronized(stateLock) {
                    if (!isCurrentLoadLocked(epoch, opId, expectedOwnerId, expectedGeneration)) {
                        val curSession = _uiState.value.session
                        if (curSession is PhotosSessionState.Disconnected ||
                            curSession is PhotosSessionState.CleanupPending
                        ) {
                            shouldWipeStaleCache = true
                        }
                        return@synchronized
                    }
                    if (result is PhotosLibraryLoadResult.StaleGeneration ||
                        (result is PhotosLibraryLoadResult.Success &&
                            (result.ownerId != expectedOwnerId || result.generation != expectedGeneration)) ||
                        (result is PhotosLibraryLoadResult.Offline &&
                            (result.ownerId != expectedOwnerId || result.generation != expectedGeneration))
                    ) {
                        activeLoadOpId = 0L
                        return@synchronized
                    }

                    activeLoadOpId = 0L
                    val (hydratedSnapshot, updatedStats) = hydratedPair
                    _uiState.update { current ->
                        val nextLibrary = when (result) {
                            is PhotosLibraryLoadResult.Disconnected -> PhotosLibraryState.Disconnected
                            is PhotosLibraryLoadResult.Empty -> PhotosLibraryState.Empty
                            is PhotosLibraryLoadResult.Offline -> PhotosLibraryState.Offline(
                                cachedSnapshot = hydratedSnapshot,
                            )

                            is PhotosLibraryLoadResult.Failure -> PhotosLibraryState.Error(result.errorCode)
                            is PhotosLibraryLoadResult.Success -> {
                                val snap = hydratedSnapshot
                                if (snap == null || (snap.items.isEmpty() && snap.albums.isEmpty())) {
                                    PhotosLibraryState.Empty
                                } else {
                                    PhotosLibraryState.Ready(snap)
                                }
                            }

                            is PhotosLibraryLoadResult.SessionExpired,
                            is PhotosLibraryLoadResult.StaleGeneration,
                            is PhotosLibraryLoadResult.CommitUncertain,
                            -> current.library
                        }
                        current.copy(
                            library = nextLibrary,
                            cacheStats = updatedStats,
                        )
                    }
                }
                if (shouldWipeStaleCache) {
                    withContext(NonCancellable + ioDispatcher) {
                        cache.clearAll()
                    }
                }
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentLoadLocked(epoch, opId, expectedOwnerId, expectedGeneration)) {
                        activeLoadOpId = 0L
                        _uiState.update { current ->
                            current.copy(
                                library = PhotosLibraryState.Empty,
                                statusBanner = PhotosStatusBanner.Cancelled,
                            )
                        }
                    }
                }
                throw cancelled
            } catch (_: Throwable) {
                synchronized(stateLock) {
                    if (isCurrentLoadLocked(epoch, opId, expectedOwnerId, expectedGeneration)) {
                        activeLoadOpId = 0L
                        _uiState.update { current ->
                            current.copy(library = PhotosLibraryState.Error(PhotosErrorCode.LoadFailed))
                        }
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (isCurrentLoadLocked(epoch, opId, expectedOwnerId, expectedGeneration)) {
                activeLoadJob = job
            }
        }
    }

    fun cancelActiveLoad() {
        val (jobToCancel, wasLoading) = synchronized(stateLock) {
            val job = activeLoadJob
            val hadActive = activeLoadOpId != 0L || _uiState.value.library is PhotosLibraryState.Loading
            activeLoadJob = null
            activeLoadOpId = 0L
            job to hadActive
        }
        jobToCancel?.cancel()
        if (wasLoading && _uiState.value.session is PhotosSessionState.SignedIn) {
            _uiState.update {
                it.copy(
                    library = PhotosLibraryState.Empty,
                    statusBanner = PhotosStatusBanner.Cancelled,
                )
            }
        }
    }

    fun toggleSelectionMode() {
        _uiState.update { current ->
            if (current.selectionMode) {
                current.copy(selectionMode = false, selectedMediaIds = emptySet())
            } else {
                current.copy(selectionMode = true)
            }
        }
    }

    fun clearSelection() {
        _uiState.update { it.copy(selectionMode = false, selectedMediaIds = emptySet()) }
    }

    fun onMediaTileClick(mediaId: String, visibleOrderedIds: List<String>) {
        val current = _uiState.value
        if (current.selectionMode) {
            toggleSelectedMedia(mediaId)
        } else {
            openViewer(mediaId = mediaId, orderedIds = visibleOrderedIds)
        }
    }

    fun onMediaTileLongClick(mediaId: String) {
        _uiState.update { current ->
            val nextSet = if (mediaId in current.selectedMediaIds) {
                current.selectedMediaIds - mediaId
            } else {
                current.selectedMediaIds + mediaId
            }
            current.copy(
                selectionMode = nextSet.isNotEmpty(),
                selectedMediaIds = nextSet,
            )
        }
    }

    private fun toggleSelectedMedia(mediaId: String) {
        _uiState.update { current ->
            val nextSet = if (mediaId in current.selectedMediaIds) {
                current.selectedMediaIds - mediaId
            } else {
                current.selectedMediaIds + mediaId
            }
            current.copy(
                selectionMode = nextSet.isNotEmpty(),
                selectedMediaIds = nextSet,
            )
        }
    }

    fun openAlbum(albumId: String) {
        _uiState.update {
            it.copy(
                selectedDestination = PhotosDestination.Albums,
                activeAlbumId = albumId,
            )
        }
    }

    fun closeAlbum() {
        _uiState.update { it.copy(activeAlbumId = null) }
    }

    fun openViewer(mediaId: String, orderedIds: List<String>) {
        val index = orderedIds.indexOf(mediaId)
        if (index < 0) return
        _uiState.update {
            it.copy(
                viewer = PhotosViewerState(
                    mediaIds = orderedIds,
                    currentIndex = index,
                ),
            )
        }
    }

    fun viewerPrevious() {
        _uiState.update { current ->
            val viewer = current.viewer ?: return@update current
            if (!viewer.hasPrevious) return@update current
            current.copy(
                viewer = viewer.copy(
                    currentIndex = viewer.currentIndex - 1,
                    isZoomedIn = false,
                ),
            )
        }
    }

    fun viewerNext() {
        _uiState.update { current ->
            val viewer = current.viewer ?: return@update current
            if (!viewer.hasNext) return@update current
            current.copy(
                viewer = viewer.copy(
                    currentIndex = viewer.currentIndex + 1,
                    isZoomedIn = false,
                ),
            )
        }
    }

    fun toggleViewerMetadata() {
        _uiState.update { current ->
            val viewer = current.viewer ?: return@update current
            current.copy(viewer = viewer.copy(showMetadata = !viewer.showMetadata))
        }
    }

    fun toggleViewerZoom() {
        _uiState.update { current ->
            val viewer = current.viewer ?: return@update current
            current.copy(viewer = viewer.copy(isZoomedIn = !viewer.isZoomedIn))
        }
    }

    fun closeViewer() {
        _uiState.update { it.copy(viewer = null) }
    }

    fun requestClearCache() {
        _uiState.update { it.copy(showClearCacheDialog = true) }
    }

    fun dismissClearCacheDialog() {
        _uiState.update { it.copy(showClearCacheDialog = false) }
    }

    fun confirmClearCache() {
        _uiState.update { it.copy(showClearCacheDialog = false) }
        scope.launch {
            val (cleared, updatedStats) = withContext(ioDispatcher) {
                val ok = cache.clearAll()
                ok to cache.stats()
            }
            val currentLib = _uiState.value.library
            val updatedLib = withContext(ioDispatcher) {
                when (currentLib) {
                    is PhotosLibraryState.Ready -> PhotosLibraryState.Ready(currentLib.snapshot.withCacheFlags(cache))
                    is PhotosLibraryState.Offline -> PhotosLibraryState.Offline(currentLib.cachedSnapshot?.withCacheFlags(cache))
                    else -> currentLib
                }
            }
            _uiState.update { current ->
                val libToApply = if (current.library::class == currentLib::class) updatedLib else current.library
                current.copy(
                    library = libToApply,
                    cacheStats = updatedStats,
                    authError = if (cleared) current.authError else PhotosErrorCode.CleanupFailed,
                    statusBanner = if (cleared) PhotosStatusBanner.CacheCleared else null,
                )
            }
        }
    }

    private fun isCurrentAuthLocked(epoch: Long, opId: Long): Boolean {
        return epoch == sessionEpoch && opId != 0L && opId == activeAuthOpId
    }

    private fun isCurrentLoadLocked(
        epoch: Long,
        opId: Long,
        expectedOwnerId: String,
        expectedGeneration: Long,
    ): Boolean {
        val session = _uiState.value.session
        return epoch == sessionEpoch &&
            opId != 0L &&
            opId == activeLoadOpId &&
            session is PhotosSessionState.SignedIn &&
            session.ownerId == expectedOwnerId &&
            session.generation == expectedGeneration
    }

    private fun isCurrentLogoutLocked(epoch: Long, opId: Long): Boolean {
        return epoch == sessionEpoch && opId != 0L && opId == activeLogoutOpId
    }

    private data class ColdStartEvaluation(
        val session: PhotosSessionState,
        val authError: PhotosErrorCode?,
        val cacheStats: app.acloudroid.suite.photos.model.PhotosCacheStats,
    )

    companion object {
        private fun cleanupErrorForReason(reason: PhotosCleanupReason): PhotosErrorCode = when (reason) {
            PhotosCleanupReason.StartupStorageUncertain -> PhotosErrorCode.StartupStorageUncertain
            PhotosCleanupReason.CommitUncertain -> PhotosErrorCode.CommitUncertain
            PhotosCleanupReason.StartupCleanupFailed,
            PhotosCleanupReason.LogoutCleanupFailed,
            -> PhotosErrorCode.CleanupFailed
        }

        /**
         * First-APK cold-start policy (runs off the UI thread on [ioDispatcher]):
         * - Never auto-restores an Apple session.
         * - Requires confirmed cleanup of previous ciphertext/key/cache before explicit sign-in.
         * - Enters fail-closed [PhotosSessionState.CleanupPending] if storage state is uncertain
         *   or cleanup fails, blocking sign-in and data access until retry succeeds.
         */
        private fun evaluateColdStartOnIo(
            backend: PhotosBackendGateway,
            cache: PhotosSandboxCache,
        ): ColdStartEvaluation {
            val storageState = runCatching { backend.inspectStartupStorageState() }
                .getOrElse { PhotosStartupStorageState.Uncertain }
            val hasLeftoverCache = cache.stats().fileCount > 0 || cache.orphanTempFileCount() > 0

            if (storageState == PhotosStartupStorageState.Uncertain) {
                return ColdStartEvaluation(
                    session = PhotosSessionState.CleanupPending(
                        reason = PhotosCleanupReason.StartupStorageUncertain,
                    ),
                    authError = PhotosErrorCode.StartupStorageUncertain,
                    cacheStats = cache.stats(),
                )
            }

            if (storageState == PhotosStartupStorageState.RequiresCleanup || hasLeftoverCache) {
                val artifactOutcome = runCatching { backend.clearPreviousSessionArtifacts() }
                    .getOrElse { PhotosCleanupOutcome.Uncertain }
                val cacheClean = cache.clearAll() &&
                    cache.stats().fileCount == 0 &&
                    cache.orphanTempFileCount() == 0
                if (artifactOutcome != PhotosCleanupOutcome.ConfirmedClean || !cacheClean) {
                    val reason = if (artifactOutcome == PhotosCleanupOutcome.Uncertain) {
                        PhotosCleanupReason.StartupStorageUncertain
                    } else {
                        PhotosCleanupReason.StartupCleanupFailed
                    }
                    return ColdStartEvaluation(
                        session = PhotosSessionState.CleanupPending(reason = reason),
                        authError = cleanupErrorForReason(reason),
                        cacheStats = cache.stats(),
                    )
                }
            }

            return ColdStartEvaluation(
                session = PhotosSessionState.Disconnected,
                authError = null,
                cacheStats = cache.stats(),
            )
        }

        fun filterItems(
            items: List<PhotosMediaItem>,
            filter: PhotosMediaFilter,
        ): List<PhotosMediaItem> = when (filter) {
            PhotosMediaFilter.All -> items
            PhotosMediaFilter.PhotosOnly -> items.filter { it.mediaType == PhotosMediaType.Photo }
            PhotosMediaFilter.VideosOnly -> items.filter { it.mediaType == PhotosMediaType.Video }
            PhotosMediaFilter.CachedOnly -> items.filter { it.isCachedLocally }
        }

        fun resolveSnapshot(library: PhotosLibraryState): PhotosLibrarySnapshot? = when (library) {
            is PhotosLibraryState.Ready -> library.snapshot
            is PhotosLibraryState.Offline -> library.cachedSnapshot
            else -> null
        }

        fun resolveAlbumItems(
            snapshot: PhotosLibrarySnapshot,
            album: PhotosAlbum,
        ): List<PhotosMediaItem> {
            val byId = snapshot.items.associateBy { it.id }
            return album.itemIds.mapNotNull { byId[it] }
        }
    }
}

private fun PhotosLibrarySnapshot.withCacheFlags(cache: PhotosSandboxCache): PhotosLibrarySnapshot {
    return copy(
        items = items.map { item ->
            item.copy(isCachedLocally = cache.contains(item.cacheKey))
        },
    )
}
