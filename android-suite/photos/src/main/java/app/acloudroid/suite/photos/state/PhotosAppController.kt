package app.acloudroid.suite.photos.state

import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteThemeMode
import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosBackendGateway
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.model.PhotosAlbum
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
import app.acloudroid.suite.photos.storage.PhotosExportOutcome
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Pure Kotlin state machine coordinating Photos navigation, consent, region, auth/2FA,
 * fail-closed logout with explicit teardown/cleanup states, cancellable library loading,
 * album browsing, media viewing, and sandbox cache stats.
 *
 * Concurrency & isolation invariants:
 * - Every session lifecycle transition advances [sessionEpoch] and every async operation carries a
 *   monotonic operation ID.
 * - Late completions, progress updates, errors, and cancellations from stale epochs/operations are
 *   strictly ignored and never overwrite a newer session or teardown state.
 * - Sign-in is blocked while [PhotosSessionState.LoggingOut] or [PhotosSessionState.CleanupPending]
 *   is active.
 * - Credentials and 2FA codes are never stored in [PhotosUiState] or saved instance state.
 */
class PhotosAppController(
    private val scope: CoroutineScope,
    private val backend: PhotosBackendGateway,
    private val cache: PhotosSandboxCache,
) {
    private val _uiState = MutableStateFlow(
        evaluateColdStartState(backend = backend, cache = cache),
    )
    val uiState: StateFlow<PhotosUiState> = _uiState.asStateFlow()

    private val stateLock = Any()
    private var sessionEpoch: Long = 0L
    private var nextOpId: Long = 0L
    private var activeAuthOpId: Long = 0L
    private var activeLoadOpId: Long = 0L
    private var activeExportOpId: Long = 0L
    private var activeLogoutOpId: Long = 0L

    private var activeLoadJob: Job? = null
    private var activeAuthJob: Job? = null
    private var activeExportJob: Job? = null
    private var activeLogoutJob: Job? = null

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
            is PhotosSessionState.LoggingOut -> {
                _uiState.update { it.copy(authError = PhotosErrorCode.LogoutInProgress) }
                return
            }

            is PhotosSessionState.CleanupPending -> {
                val error = if (current.session.reason == PhotosCleanupReason.StartupStorageUncertain) {
                    PhotosErrorCode.StartupStorageUncertain
                } else {
                    PhotosErrorCode.CleanupFailed
                }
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
        if (!backend.isDebugFixtureBackend) {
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
            activeExportOpId = 0L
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

        val job = scope.launch {
            try {
                val result = backend.beginSignIn(region, accountIdentifier, password)
                var shouldRefresh = false
                synchronized(stateLock) {
                    if (!isCurrentAuthLocked(epoch, opId)) return@launch
                    activeAuthOpId = 0L
                    when (result) {
                        is PhotosAuthStepResult.TwoFactorChallenge -> {
                            _uiState.update {
                                it.copy(
                                    session = PhotosSessionState.TwoFactorRequired(result.region),
                                    authError = null,
                                )
                            }
                        }

                        is PhotosAuthStepResult.Authenticated -> {
                            _uiState.update {
                                it.copy(
                                    session = PhotosSessionState.SignedIn(
                                        region = result.region,
                                        displayLabel = result.displayLabel,
                                        isSyntheticFixture = result.isSyntheticFixture,
                                    ),
                                    authError = null,
                                )
                            }
                            shouldRefresh = true
                        }

                        is PhotosAuthStepResult.Failure -> {
                            _uiState.update {
                                it.copy(
                                    session = PhotosSessionState.Disconnected,
                                    authError = result.errorCode,
                                )
                            }
                        }
                    }
                }
                if (shouldRefresh) {
                    refreshLibrary()
                }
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
        val region = when (session) {
            is PhotosSessionState.TwoFactorRequired -> session.region
            else -> return
        }
        if (!backend.isDebugFixtureBackend) {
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
                session = PhotosSessionState.VerifyingTwoFactor(region),
                authError = null,
                statusBanner = null,
            )
        }

        val job = scope.launch {
            try {
                val result = backend.submitTwoFactorCode(region, trimmed)
                var shouldRefresh = false
                synchronized(stateLock) {
                    if (!isCurrentAuthLocked(epoch, opId)) return@launch
                    activeAuthOpId = 0L
                    when (result) {
                        is PhotosAuthStepResult.Authenticated -> {
                            _uiState.update {
                                it.copy(
                                    session = PhotosSessionState.SignedIn(
                                        region = result.region,
                                        displayLabel = result.displayLabel,
                                        isSyntheticFixture = result.isSyntheticFixture,
                                    ),
                                    authError = null,
                                )
                            }
                            shouldRefresh = true
                        }

                        is PhotosAuthStepResult.TwoFactorChallenge -> {
                            _uiState.update {
                                it.copy(
                                    session = PhotosSessionState.TwoFactorRequired(result.region),
                                    authError = null,
                                )
                            }
                        }

                        is PhotosAuthStepResult.Failure -> {
                            _uiState.update {
                                it.copy(
                                    session = PhotosSessionState.TwoFactorRequired(region),
                                    authError = result.errorCode,
                                )
                            }
                        }
                    }
                }
                if (shouldRefresh) {
                    refreshLibrary()
                }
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
                                session = PhotosSessionState.TwoFactorRequired(region),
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

    fun cancelActiveAuth() {
        val (jobToCancel, shouldUpdate) = synchronized(stateLock) {
            val currentSession = _uiState.value.session
            val isCancellableState = currentSession is PhotosSessionState.Authenticating ||
                currentSession is PhotosSessionState.TwoFactorRequired ||
                currentSession is PhotosSessionState.VerifyingTwoFactor
            val job = activeAuthJob
            activeAuthJob = null
            activeAuthOpId = 0L
            if (isCancellableState) {
                sessionEpoch += 1L
            }
            job to (isCancellableState || job?.isActive == true)
        }
        jobToCancel?.cancel()
        if (shouldUpdate) {
            _uiState.update { current ->
                if (current.session is PhotosSessionState.LoggingOut ||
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
        if (currentSession is PhotosSessionState.LoggingOut) return
        if (currentSession is PhotosSessionState.CleanupPending) {
            retryLogoutCleanup()
            return
        }

        val (epoch, logoutOpId, jobsToCancel) = synchronized(stateLock) {
            sessionEpoch += 1L
            activeAuthOpId = 0L
            activeLoadOpId = 0L
            activeExportOpId = 0L
            val newLogoutOpId = ++nextOpId
            activeLogoutOpId = newLogoutOpId

            val toCancel = listOfNotNull(activeLoadJob, activeAuthJob, activeExportJob, activeLogoutJob)
            activeLoadJob = null
            activeAuthJob = null
            activeExportJob = null
            activeLogoutJob = null
            Triple(sessionEpoch, newLogoutOpId, toCancel)
        }
        jobsToCancel.forEach { it.cancel() }

        // Fail-closed immediately: wipe local cache and transition to explicit LoggingOut before
        // suspending on backend.signOut() so login and authenticated ops are blocked until teardown.
        cache.clearAll()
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
                cacheStats = cache.stats(),
                statusBanner = null,
            )
        }

        val job = scope.launch {
            try {
                backend.signOut()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Throwable) {
                // Fail-closed: proceed to mandatory local cleanup verification even if backend signOut fails.
            }

            // Re-run cleanup after backend.signOut() to remove any files/artifacts written during
            // teardown and verify both session artifacts and sandbox cache are genuinely clean.
            val artifactOutcome = runCatching { backend.clearPreviousSessionArtifacts() }
                .getOrElse { PhotosCleanupOutcome.Uncertain }
            val cacheClean = cache.clearAll() &&
                cache.stats().fileCount == 0 &&
                cache.orphanTempFileCount() == 0
            val cleanupSucceeded = artifactOutcome == PhotosCleanupOutcome.ConfirmedClean && cacheClean

            synchronized(stateLock) {
                if (!isCurrentLogoutLocked(epoch, logoutOpId)) return@launch
                activeLogoutOpId = 0L
                activeLogoutJob = null
                val finalStats = cache.stats()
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
     * Retries cleanup when cold start or a prior logout left [PhotosSessionState.CleanupPending].
     * Transitions to normal [PhotosSessionState.Disconnected] only when both previous session
     * artifacts and local sandbox cache are confirmed clean.
     */
    fun retryLogoutCleanup() {
        val pending = _uiState.value.session as? PhotosSessionState.CleanupPending ?: return
        val artifactOutcome = runCatching { backend.clearPreviousSessionArtifacts() }
            .getOrElse { PhotosCleanupOutcome.Uncertain }
        val cacheClean = cache.clearAll() &&
            cache.stats().fileCount == 0 &&
            cache.orphanTempFileCount() == 0
        val cleanupSucceeded = artifactOutcome == PhotosCleanupOutcome.ConfirmedClean && cacheClean
        val stats = cache.stats()
        synchronized(stateLock) {
            if (_uiState.value.session !is PhotosSessionState.CleanupPending) return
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
                val nextError = if (nextReason == PhotosCleanupReason.StartupStorageUncertain) {
                    PhotosErrorCode.StartupStorageUncertain
                } else {
                    PhotosErrorCode.CleanupFailed
                }
                _uiState.update {
                    it.copy(
                        session = PhotosSessionState.CleanupPending(reason = nextReason),
                        library = PhotosLibraryState.Disconnected,
                        authError = nextError,
                        cacheStats = stats,
                    )
                }
            }
        }
    }

    fun refreshLibrary() {
        val session = _uiState.value.session
        if (session !is PhotosSessionState.SignedIn) {
            _uiState.update { it.copy(library = PhotosLibraryState.Disconnected) }
            return
        }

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
                val result = backend.loadLibrary(
                    region = session.region,
                    onProgress = { progress ->
                        synchronized(stateLock) {
                            if (!isCurrentLoadLocked(epoch, opId)) return@synchronized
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

                synchronized(stateLock) {
                    if (!isCurrentLoadLocked(epoch, opId)) {
                        // Guarded cleanup: if a stale backend wrote cache entries after teardown,
                        // wipe them when the app is disconnected/pending cleanup and never publish.
                        val curSession = _uiState.value.session
                        if (curSession is PhotosSessionState.Disconnected ||
                            curSession is PhotosSessionState.CleanupPending
                        ) {
                            cache.clearAll()
                        }
                        return@launch
                    }
                    activeLoadOpId = 0L
                    val updatedStats = cache.stats()
                    _uiState.update { current ->
                        val nextLibrary = when (result) {
                            is PhotosLibraryLoadResult.Disconnected -> PhotosLibraryState.Disconnected
                            is PhotosLibraryLoadResult.Empty -> PhotosLibraryState.Empty
                            is PhotosLibraryLoadResult.Offline -> PhotosLibraryState.Offline(
                                cachedSnapshot = result.cachedSnapshot?.withCacheFlags(cache),
                            )

                            is PhotosLibraryLoadResult.Failure -> PhotosLibraryState.Error(result.errorCode)
                            is PhotosLibraryLoadResult.Success -> {
                                val hydrated = result.snapshot.withCacheFlags(cache)
                                if (hydrated.items.isEmpty() && hydrated.albums.isEmpty()) {
                                    PhotosLibraryState.Empty
                                } else {
                                    PhotosLibraryState.Ready(hydrated)
                                }
                            }
                        }
                        current.copy(
                            library = nextLibrary,
                            cacheStats = updatedStats,
                        )
                    }
                }
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentLoadLocked(epoch, opId)) {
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
                    if (isCurrentLoadLocked(epoch, opId)) {
                        activeLoadOpId = 0L
                        _uiState.update { current ->
                            current.copy(library = PhotosLibraryState.Error(PhotosErrorCode.LoadFailed))
                        }
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (isCurrentLoadLocked(epoch, opId)) {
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
        val jobToCancel = synchronized(stateLock) {
            val job = activeExportJob
            activeExportJob = null
            activeExportOpId = 0L
            job
        }
        jobToCancel?.cancel()
        _uiState.update { it.copy(viewer = null) }
    }

    fun runExport(exportBlock: suspend () -> PhotosExportOutcome) {
        if (_uiState.value.session !is PhotosSessionState.SignedIn) return

        val (epoch, opId, jobToCancel) = synchronized(stateLock) {
            val newOpId = ++nextOpId
            activeExportOpId = newOpId
            val previousExport = activeExportJob
            Triple(sessionEpoch, newOpId, previousExport)
        }
        jobToCancel?.cancel()

        _uiState.update { current ->
            current.copy(
                viewer = current.viewer?.copy(isExporting = true),
                statusBanner = null,
            )
        }

        val job = scope.launch {
            try {
                val outcome = exportBlock()
                synchronized(stateLock) {
                    if (!isCurrentExportLocked(epoch, opId)) return@launch
                    activeExportOpId = 0L
                    val banner = when (outcome) {
                        PhotosExportOutcome.Success -> PhotosStatusBanner.ExportSuccess
                        PhotosExportOutcome.Cancelled -> PhotosStatusBanner.ExportCancelled
                        PhotosExportOutcome.NotCached -> PhotosStatusBanner.ExportNotCached
                        PhotosExportOutcome.Failed -> PhotosStatusBanner.ExportFailed
                    }
                    _uiState.update { current ->
                        current.copy(
                            viewer = current.viewer?.copy(isExporting = false),
                            statusBanner = banner,
                        )
                    }
                }
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentExportLocked(epoch, opId)) {
                        activeExportOpId = 0L
                        _uiState.update { current ->
                            current.copy(
                                viewer = current.viewer?.copy(isExporting = false),
                                statusBanner = PhotosStatusBanner.ExportCancelled,
                            )
                        }
                    }
                }
                throw cancelled
            } catch (_: Throwable) {
                synchronized(stateLock) {
                    if (isCurrentExportLocked(epoch, opId)) {
                        activeExportOpId = 0L
                        _uiState.update { current ->
                            current.copy(
                                viewer = current.viewer?.copy(isExporting = false),
                                statusBanner = PhotosStatusBanner.ExportFailed,
                            )
                        }
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (isCurrentExportLocked(epoch, opId)) {
                activeExportJob = job
            }
        }
    }

    fun requestClearCache() {
        _uiState.update { it.copy(showClearCacheDialog = true) }
    }

    fun dismissClearCacheDialog() {
        _uiState.update { it.copy(showClearCacheDialog = false) }
    }

    fun confirmClearCache() {
        val cleared = cache.clearAll()
        val updatedStats = cache.stats()
        _uiState.update { current ->
            val nextLibrary = when (val lib = current.library) {
                is PhotosLibraryState.Ready -> PhotosLibraryState.Ready(lib.snapshot.withCacheFlags(cache))
                is PhotosLibraryState.Offline -> PhotosLibraryState.Offline(lib.cachedSnapshot?.withCacheFlags(cache))
                else -> lib
            }
            current.copy(
                library = nextLibrary,
                cacheStats = updatedStats,
                showClearCacheDialog = false,
                authError = if (cleared) current.authError else PhotosErrorCode.CleanupFailed,
                statusBanner = if (cleared) PhotosStatusBanner.CacheCleared else null,
            )
        }
    }

    private fun isCurrentAuthLocked(epoch: Long, opId: Long): Boolean {
        return epoch == sessionEpoch && opId != 0L && opId == activeAuthOpId
    }

    private fun isCurrentLoadLocked(epoch: Long, opId: Long): Boolean {
        return epoch == sessionEpoch &&
            opId != 0L &&
            opId == activeLoadOpId &&
            _uiState.value.session is PhotosSessionState.SignedIn
    }

    private fun isCurrentExportLocked(epoch: Long, opId: Long): Boolean {
        return epoch == sessionEpoch &&
            opId != 0L &&
            opId == activeExportOpId &&
            _uiState.value.session is PhotosSessionState.SignedIn
    }

    private fun isCurrentLogoutLocked(epoch: Long, opId: Long): Boolean {
        return epoch == sessionEpoch && opId != 0L && opId == activeLogoutOpId
    }

    companion object {
        /**
         * Temporary first-test-APK cold-start policy:
         * - Never auto-restores an Apple session.
         * - Requires confirmed cleanup of previous ciphertext/key/cache before explicit sign-in.
         * - Enters fail-closed [PhotosSessionState.CleanupPending] if storage state is uncertain
         *   or cleanup fails, blocking sign-in and data access until retry succeeds.
         */
        private fun evaluateColdStartState(
            backend: PhotosBackendGateway,
            cache: PhotosSandboxCache,
        ): PhotosUiState {
            val storageState = runCatching { backend.inspectStartupStorageState() }
                .getOrElse { PhotosStartupStorageState.Uncertain }
            val hasLeftoverCache = cache.stats().fileCount > 0 || cache.orphanTempFileCount() > 0

            if (storageState == PhotosStartupStorageState.Uncertain) {
                return PhotosUiState(
                    session = PhotosSessionState.CleanupPending(
                        reason = PhotosCleanupReason.StartupStorageUncertain,
                    ),
                    library = PhotosLibraryState.Disconnected,
                    authError = PhotosErrorCode.StartupStorageUncertain,
                    cacheStats = cache.stats(),
                    isDebugFixtureBackend = backend.isDebugFixtureBackend,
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
                    val error = if (reason == PhotosCleanupReason.StartupStorageUncertain) {
                        PhotosErrorCode.StartupStorageUncertain
                    } else {
                        PhotosErrorCode.CleanupFailed
                    }
                    return PhotosUiState(
                        session = PhotosSessionState.CleanupPending(reason = reason),
                        library = PhotosLibraryState.Disconnected,
                        authError = error,
                        cacheStats = cache.stats(),
                        isDebugFixtureBackend = backend.isDebugFixtureBackend,
                    )
                }
            }

            return PhotosUiState(
                session = PhotosSessionState.Disconnected,
                library = PhotosLibraryState.Disconnected,
                cacheStats = cache.stats(),
                isDebugFixtureBackend = backend.isDebugFixtureBackend,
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
