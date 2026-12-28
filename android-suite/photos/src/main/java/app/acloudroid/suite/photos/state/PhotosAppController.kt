package app.acloudroid.suite.photos.state

import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteThemeMode
import app.acloudroid.suite.photos.data.PhotosAuthStepResult
import app.acloudroid.suite.photos.data.PhotosBackendGateway
import app.acloudroid.suite.photos.data.PhotosLibraryLoadResult
import app.acloudroid.suite.photos.model.PhotosAlbum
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
 * logout, cancellable library loading, album browsing, media viewing, and sandbox cache stats.
 *
 * Credentials and 2FA codes are never stored in [PhotosUiState] or saved instance state.
 */
class PhotosAppController(
    private val scope: CoroutineScope,
    private val backend: PhotosBackendGateway,
    private val cache: PhotosSandboxCache,
) {
    private val _uiState = MutableStateFlow(
        PhotosUiState(
            isDebugFixtureBackend = backend.isDebugFixtureBackend,
            cacheStats = cache.stats(),
        ),
    )
    val uiState: StateFlow<PhotosUiState> = _uiState.asStateFlow()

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
            if (current.session is PhotosSessionState.SignedIn) {
                current
            } else {
                current.copy(selectedRegion = region, authError = null)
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

        activeAuthJob?.cancel()
        val region = current.selectedRegion
        _uiState.update {
            it.copy(
                session = PhotosSessionState.Authenticating,
                authError = null,
                statusBanner = null,
            )
        }

        activeAuthJob = scope.launch {
            try {
                when (val result = backend.beginSignIn(region, accountIdentifier, password)) {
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
                        refreshLibrary()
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
            } catch (_: CancellationException) {
                _uiState.update {
                    it.copy(
                        session = PhotosSessionState.Disconnected,
                        authError = null,
                        statusBanner = PhotosStatusBanner.Cancelled,
                    )
                }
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

        activeAuthJob?.cancel()
        _uiState.update {
            it.copy(
                session = PhotosSessionState.VerifyingTwoFactor(region),
                authError = null,
                statusBanner = null,
            )
        }

        activeAuthJob = scope.launch {
            try {
                when (val result = backend.submitTwoFactorCode(region, trimmed)) {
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
                        refreshLibrary()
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
            } catch (_: CancellationException) {
                _uiState.update {
                    it.copy(
                        session = PhotosSessionState.Disconnected,
                        authError = null,
                        statusBanner = PhotosStatusBanner.Cancelled,
                    )
                }
            }
        }
    }

    fun cancelActiveAuth() {
        val hadActiveJob = activeAuthJob?.isActive == true
        activeAuthJob?.cancel()
        activeAuthJob = null
        val currentSession = _uiState.value.session
        if (hadActiveJob ||
            currentSession is PhotosSessionState.Authenticating ||
            currentSession is PhotosSessionState.TwoFactorRequired ||
            currentSession is PhotosSessionState.VerifyingTwoFactor
        ) {
            _uiState.update {
                it.copy(
                    session = PhotosSessionState.Disconnected,
                    authError = null,
                    statusBanner = PhotosStatusBanner.Cancelled,
                )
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
        activeLoadJob?.cancel()
        activeAuthJob?.cancel()
        activeExportJob?.cancel()
        activeLoadJob = null
        activeAuthJob = null
        activeExportJob = null

        // Fail-closed immediately: wipe the local read-only sandbox cache and disconnect UI
        // state before suspending on backend.signOut() so no authenticated operations can run
        // during teardown and backend failures cannot leave the session or cache active.
        cache.clearAll()
        _uiState.update {
            it.copy(
                session = PhotosSessionState.Disconnected,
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

        activeLogoutJob?.cancel()
        activeLogoutJob = scope.launch {
            try {
                backend.signOut()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Throwable) {
                // Fail-closed: local state and cache are already cleared; never restore SignedIn
                // or surface raw exception details on sign-out failure.
            } finally {
                if (_uiState.value.session is PhotosSessionState.Disconnected) {
                    cache.clearAll()
                    _uiState.update { current ->
                        if (current.session is PhotosSessionState.Disconnected) {
                            current.copy(
                                library = PhotosLibraryState.Disconnected,
                                cacheStats = cache.stats(),
                            )
                        } else {
                            current
                        }
                    }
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

        activeLoadJob?.cancel()
        _uiState.update {
            it.copy(
                library = PhotosLibraryState.Loading(progress = null),
                statusBanner = null,
            )
        }

        activeLoadJob = scope.launch {
            try {
                val result = backend.loadLibrary(
                    region = session.region,
                    onProgress = { progress ->
                        _uiState.update { current ->
                            if (current.library is PhotosLibraryState.Loading) {
                                current.copy(library = PhotosLibraryState.Loading(progress = progress))
                            } else {
                                current
                            }
                        }
                    },
                )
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
            } catch (_: CancellationException) {
                _uiState.update { current ->
                    current.copy(
                        library = PhotosLibraryState.Empty,
                        statusBanner = PhotosStatusBanner.Cancelled,
                    )
                }
            }
        }
    }

    fun cancelActiveLoad() {
        val job = activeLoadJob
        activeLoadJob = null
        if (job != null && job.isActive) {
            job.cancel()
        } else if (_uiState.value.library is PhotosLibraryState.Loading) {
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
        activeExportJob?.cancel()
        activeExportJob = null
        _uiState.update { it.copy(viewer = null) }
    }

    fun runExport(exportBlock: suspend () -> PhotosExportOutcome) {
        activeExportJob?.cancel()
        _uiState.update { current ->
            current.copy(
                viewer = current.viewer?.copy(isExporting = true),
                statusBanner = null,
            )
        }
        activeExportJob = scope.launch {
            val outcome = try {
                exportBlock()
            } catch (_: CancellationException) {
                PhotosExportOutcome.Cancelled
            }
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
    }

    fun requestClearCache() {
        _uiState.update { it.copy(showClearCacheDialog = true) }
    }

    fun dismissClearCacheDialog() {
        _uiState.update { it.copy(showClearCacheDialog = false) }
    }

    fun confirmClearCache() {
        cache.clearAll()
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
                statusBanner = PhotosStatusBanner.CacheCleared,
            )
        }
    }

    companion object {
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
