package app.acloudroid.suite.drive.state

import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteThemeMode
import app.acloudroid.suite.drive.data.DriveAuthStepResult
import app.acloudroid.suite.drive.data.DriveBackendGateway
import app.acloudroid.suite.drive.data.DriveFolderLoadResult
import app.acloudroid.suite.drive.data.DrivePreviewLoadResult
import app.acloudroid.suite.drive.model.DriveBreadcrumb
import app.acloudroid.suite.drive.model.DriveCleanupOutcome
import app.acloudroid.suite.drive.model.DriveCleanupReason
import app.acloudroid.suite.drive.model.DriveCursor
import app.acloudroid.suite.drive.model.DriveDebugScenario
import app.acloudroid.suite.drive.model.DriveDestination
import app.acloudroid.suite.drive.model.DriveDetailState
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveFolderId
import app.acloudroid.suite.drive.model.DriveFolderState
import app.acloudroid.suite.drive.model.DriveItem
import app.acloudroid.suite.drive.model.DriveItemKind
import app.acloudroid.suite.drive.model.DrivePreviewCapability
import app.acloudroid.suite.drive.model.DrivePreviewContent
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.model.DriveSessionState
import app.acloudroid.suite.drive.model.DriveSortOrder
import app.acloudroid.suite.drive.model.DriveStartupStorageState
import app.acloudroid.suite.drive.model.DriveStatusBanner
import app.acloudroid.suite.drive.model.DriveUiState
import app.acloudroid.suite.drive.model.DriveViewMode
import app.acloudroid.suite.drive.storage.DriveSandboxCache
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Pure Kotlin state machine coordinating Drive read-only folder navigation, bounded pagination,
 * loaded-items filtering, sorting, safe local preview, consent, region, auth/2FA, fail-closed
 * cold-start/logout cleanup, and private cache stats.
 *
 * Concurrency & isolation invariants:
 * - Every session transition advances [sessionEpoch] and every async operation carries a monotonic
 *   operation ID.
 * - Late completions, progress callbacks, errors, and cancellations from stale epochs/operations
 *   are strictly ignored and never overwrite newer state.
 * - Sign-in is blocked while [DriveSessionState.LoggingOut] or [DriveSessionState.CleanupPending]
 *   is active, or when [DriveBackendGateway.isSignInSupported] is false.
 * - Revoking consent during active auth cancels auth immediately; revoking consent while signed in
 *   triggers fail-closed logout and cleanup.
 * - Credentials and 2FA codes are never stored in [DriveUiState] or saved instance state.
 */
class DriveAppController(
    private val scope: CoroutineScope,
    private val backend: DriveBackendGateway,
    private val cache: DriveSandboxCache,
    private val maxLoadedItemsPerFolder: Int = DEFAULT_MAX_LOADED_ITEMS_PER_FOLDER,
    private val maxFolderDepth: Int = DEFAULT_MAX_FOLDER_DEPTH,
) {
    private val _uiState = MutableStateFlow(
        evaluateColdStartState(backend = backend, cache = cache),
    )
    val uiState: StateFlow<DriveUiState> = _uiState.asStateFlow()

    private val stateLock = Any()
    private var sessionEpoch: Long = 0L
    private var nextOpId: Long = 0L
    private var activeAuthOpId: Long = 0L
    private var activeFolderOpId: Long = 0L
    private var activePageOpId: Long = 0L
    private var activePreviewOpId: Long = 0L
    private var activeLogoutOpId: Long = 0L

    private var activeAuthJob: Job? = null
    private var activeFolderJob: Job? = null
    private var activePageJob: Job? = null
    private var activePreviewJob: Job? = null
    private var activeLogoutJob: Job? = null
    private var cleanupRetryRunning = false

    private var seenCursorsForFolder: MutableSet<String> = mutableSetOf()

    fun selectDestination(destination: DriveDestination) {
        _uiState.update { current ->
            current.copy(selectedDestination = destination)
        }
    }

    fun setSortOrder(sortOrder: DriveSortOrder) {
        _uiState.update { it.copy(sortOrder = sortOrder) }
    }

    fun setViewMode(viewMode: DriveViewMode) {
        _uiState.update { it.copy(viewMode = viewMode) }
    }

    fun updateLoadedSearchQuery(query: String) {
        _uiState.update { it.copy(loadedSearchQuery = query.take(MAX_SEARCH_QUERY_LENGTH)) }
    }

    fun clearLoadedSearchQuery() {
        _uiState.update { it.copy(loadedSearchQuery = "") }
    }

    fun setConsentGranted(granted: Boolean) {
        val currentSession = _uiState.value.session
        _uiState.update { current ->
            current.copy(
                consentGranted = granted,
                authError = if (granted && current.authError == DriveErrorCode.ConsentRequired) {
                    null
                } else {
                    current.authError
                },
            )
        }
        if (!granted) {
            when (currentSession) {
                is DriveSessionState.Authenticating,
                is DriveSessionState.TwoFactorRequired,
                is DriveSessionState.VerifyingTwoFactor,
                -> cancelActiveAuth()

                is DriveSessionState.SignedIn -> confirmLogout()
                else -> Unit
            }
        }
    }

    fun selectRegion(region: DriveRegion) {
        _uiState.update { current ->
            if (current.session !is DriveSessionState.Disconnected) {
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

    fun selectDebugScenario(scenario: DriveDebugScenario) {
        if (!backend.isDebugFixtureBackend) return
        backend.setDebugScenario(scenario)
        _uiState.update { it.copy(debugScenario = scenario, statusBanner = null) }
        if (_uiState.value.session is DriveSessionState.SignedIn) {
            refreshCurrentFolder()
        }
    }

    fun startSignIn(accountIdentifier: String, password: String) {
        val current = _uiState.value
        when (current.session) {
            is DriveSessionState.LoggingOut -> {
                _uiState.update { it.copy(authError = DriveErrorCode.LogoutInProgress) }
                return
            }

            is DriveSessionState.CleanupPending -> {
                val error = if (current.session.reason == DriveCleanupReason.StartupStorageUncertain) {
                    DriveErrorCode.StartupStorageUncertain
                } else {
                    DriveErrorCode.CleanupFailed
                }
                _uiState.update { it.copy(authError = error) }
                return
            }

            is DriveSessionState.SignedIn -> return
            else -> Unit
        }

        if (!current.consentGranted) {
            _uiState.update { it.copy(authError = DriveErrorCode.ConsentRequired) }
            return
        }
        if (!backend.isSignInSupported) {
            _uiState.update {
                it.copy(
                    session = DriveSessionState.Disconnected,
                    folderState = DriveFolderState.Disconnected,
                    authError = DriveErrorCode.BackendUnavailable,
                )
            }
            return
        }
        if (accountIdentifier.isBlank() || password.isBlank()) {
            _uiState.update { it.copy(authError = DriveErrorCode.InvalidCredentials) }
            return
        }

        val (epoch, opId, jobToCancel) = synchronized(stateLock) {
            sessionEpoch += 1L
            val newOpId = ++nextOpId
            activeAuthOpId = newOpId
            activeFolderOpId = 0L
            activePageOpId = 0L
            activePreviewOpId = 0L
            val previousAuth = activeAuthJob
            Triple(sessionEpoch, newOpId, previousAuth)
        }
        jobToCancel?.cancel()

        val region = current.selectedRegion
        _uiState.update {
            it.copy(
                session = DriveSessionState.Authenticating,
                authError = null,
                statusBanner = null,
            )
        }

        val job = scope.launch {
            try {
                val result = backend.beginSignIn(region, accountIdentifier, password)
                var shouldLoadRoot = false
                synchronized(stateLock) {
                    if (!isCurrentAuthLocked(epoch, opId)) return@launch
                    activeAuthOpId = 0L
                    when (result) {
                        is DriveAuthStepResult.TwoFactorChallenge -> {
                            _uiState.update {
                                it.copy(
                                    session = DriveSessionState.TwoFactorRequired(result.region),
                                    authError = null,
                                )
                            }
                        }

                        is DriveAuthStepResult.Authenticated -> {
                            _uiState.update {
                                it.copy(
                                    session = DriveSessionState.SignedIn(
                                        region = result.region,
                                        displayLabel = result.displayLabel,
                                        isSyntheticFixture = result.isSyntheticFixture,
                                    ),
                                    breadcrumbs = listOf(DriveBreadcrumb(DriveUiState.ROOT_FOLDER_ID, null)),
                                    loadedSearchQuery = "",
                                    activeDetail = null,
                                    authError = null,
                                )
                            }
                            shouldLoadRoot = true
                        }

                        is DriveAuthStepResult.Failure -> {
                            _uiState.update {
                                it.copy(
                                    session = DriveSessionState.Disconnected,
                                    authError = result.errorCode,
                                )
                            }
                        }
                    }
                }
                if (shouldLoadRoot) {
                    refreshCurrentFolder()
                }
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentAuthLocked(epoch, opId)) {
                        activeAuthOpId = 0L
                        _uiState.update {
                            it.copy(
                                session = DriveSessionState.Disconnected,
                                authError = null,
                                statusBanner = DriveStatusBanner.Cancelled,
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
                                session = DriveSessionState.Disconnected,
                                authError = DriveErrorCode.LoadFailed,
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
            is DriveSessionState.TwoFactorRequired -> session.region
            else -> return
        }
        if (!backend.isSignInSupported) {
            _uiState.update {
                it.copy(
                    session = DriveSessionState.Disconnected,
                    authError = DriveErrorCode.BackendUnavailable,
                )
            }
            return
        }
        val trimmed = code.trim()
        if (trimmed.length != 6 || !trimmed.all { it.isDigit() }) {
            _uiState.update { it.copy(authError = DriveErrorCode.InvalidTwoFactorCode) }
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
                session = DriveSessionState.VerifyingTwoFactor(region),
                authError = null,
                statusBanner = null,
            )
        }

        val job = scope.launch {
            try {
                val result = backend.submitTwoFactorCode(region, trimmed)
                var shouldLoadRoot = false
                synchronized(stateLock) {
                    if (!isCurrentAuthLocked(epoch, opId)) return@launch
                    activeAuthOpId = 0L
                    when (result) {
                        is DriveAuthStepResult.Authenticated -> {
                            _uiState.update {
                                it.copy(
                                    session = DriveSessionState.SignedIn(
                                        region = result.region,
                                        displayLabel = result.displayLabel,
                                        isSyntheticFixture = result.isSyntheticFixture,
                                    ),
                                    breadcrumbs = listOf(DriveBreadcrumb(DriveUiState.ROOT_FOLDER_ID, null)),
                                    loadedSearchQuery = "",
                                    activeDetail = null,
                                    authError = null,
                                )
                            }
                            shouldLoadRoot = true
                        }

                        is DriveAuthStepResult.TwoFactorChallenge -> {
                            _uiState.update {
                                it.copy(
                                    session = DriveSessionState.TwoFactorRequired(result.region),
                                    authError = null,
                                )
                            }
                        }

                        is DriveAuthStepResult.Failure -> {
                            _uiState.update {
                                it.copy(
                                    session = if (result.errorCode == DriveErrorCode.CleanupFailed || result.errorCode == DriveErrorCode.StartupStorageUncertain) {
                                        DriveSessionState.CleanupPending(DriveCleanupReason.LogoutCleanupFailed)
                                    } else if (result.errorCode == DriveErrorCode.InvalidTwoFactorCode) DriveSessionState.TwoFactorRequired(region)
                                    else DriveSessionState.Disconnected,
                                    authError = result.errorCode,
                                )
                            }
                        }
                    }
                }
                if (shouldLoadRoot) {
                    refreshCurrentFolder()
                }
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentAuthLocked(epoch, opId)) {
                        activeAuthOpId = 0L
                        _uiState.update {
                            it.copy(
                                session = DriveSessionState.Disconnected,
                                authError = null,
                                statusBanner = DriveStatusBanner.Cancelled,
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
                                session = DriveSessionState.TwoFactorRequired(region),
                                authError = DriveErrorCode.LoadFailed,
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
            val isCancellable = currentSession is DriveSessionState.Authenticating ||
                currentSession is DriveSessionState.TwoFactorRequired ||
                currentSession is DriveSessionState.VerifyingTwoFactor
            val job = activeAuthJob
            activeAuthJob = null
            activeAuthOpId = 0L
            if (isCancellable) {
                sessionEpoch += 1L
            }
            job to (isCancellable || job?.isActive == true)
        }
        jobToCancel?.cancel()
        if (shouldUpdate) {
            // Cancellation can race an irrevocable native store commit. Start the same
            // verified logout/cleanup gate rather than claiming disconnected.
            confirmLogout()
        }
    }

    fun requestLogout() {
        if (_uiState.value.session is DriveSessionState.SignedIn) {
            _uiState.update { it.copy(showLogoutDialog = true) }
        }
    }

    fun dismissLogoutDialog() {
        _uiState.update { it.copy(showLogoutDialog = false) }
    }

    fun confirmLogout() {
        val currentSession = _uiState.value.session
        if (currentSession is DriveSessionState.LoggingOut) return
        if (currentSession is DriveSessionState.CleanupPending) {
            retryLogoutCleanup()
            return
        }

        val (epoch, logoutOpId, jobsToCancel) = synchronized(stateLock) {
            sessionEpoch += 1L
            activeAuthOpId = 0L
            activeFolderOpId = 0L
            activePageOpId = 0L
            activePreviewOpId = 0L
            seenCursorsForFolder.clear()

            val newLogoutOpId = ++nextOpId
            activeLogoutOpId = newLogoutOpId
            val toCancel = listOfNotNull(
                activeFolderJob,
                activePageJob,
                activePreviewJob,
                activeAuthJob,
                activeLogoutJob,
            )
            activeFolderJob = null
            activePageJob = null
            activePreviewJob = null
            activeAuthJob = null
            activeLogoutJob = null
            Triple(sessionEpoch, newLogoutOpId, toCancel)
        }
        jobsToCancel.forEach { it.cancel() }

        cache.clearAll()
        _uiState.update {
            it.copy(
                session = DriveSessionState.LoggingOut,
                folderState = DriveFolderState.Disconnected,
                breadcrumbs = listOf(DriveBreadcrumb(DriveUiState.ROOT_FOLDER_ID, null)),
                loadedSearchQuery = "",
                activeDetail = null,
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

            val artifactOutcome = runCatching { backend.clearPreviousSessionArtifacts() }
                .getOrElse { DriveCleanupOutcome.Uncertain }
            val cacheClean = cache.clearAll() &&
                cache.stats().fileCount == 0 &&
                cache.orphanTempFileCount() == 0
            val cleanupSucceeded = artifactOutcome == DriveCleanupOutcome.ConfirmedClean && cacheClean

            synchronized(stateLock) {
                if (!isCurrentLogoutLocked(epoch, logoutOpId)) return@launch
                activeLogoutOpId = 0L
                activeLogoutJob = null
                val finalStats = cache.stats()
                if (cleanupSucceeded) {
                    _uiState.update {
                        it.copy(
                            session = DriveSessionState.Disconnected,
                            folderState = DriveFolderState.Disconnected,
                            authError = null,
                            cacheStats = finalStats,
                        )
                    }
                } else {
                    _uiState.update {
                        it.copy(
                            session = DriveSessionState.CleanupPending(
                                reason = DriveCleanupReason.LogoutCleanupFailed,
                            ),
                            folderState = DriveFolderState.Disconnected,
                            authError = DriveErrorCode.CleanupFailed,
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

    fun retryLogoutCleanup() {
        val pending = _uiState.value.session as? DriveSessionState.CleanupPending ?: return
        synchronized(stateLock) {
            if (cleanupRetryRunning) return
            cleanupRetryRunning = true
        }
        scope.launch {
            try {
                val artifactOutcome = try { backend.retryPreviousSessionCleanup() }
                    catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Throwable) { DriveCleanupOutcome.Uncertain }
                val cacheClean = cache.clearAll() &&
                    cache.stats().fileCount == 0 &&
                    cache.orphanTempFileCount() == 0
                val cleanupSucceeded = artifactOutcome == DriveCleanupOutcome.ConfirmedClean && cacheClean
                val stats = cache.stats()
                synchronized(stateLock) {
                    if (_uiState.value.session !is DriveSessionState.CleanupPending) return@launch
                    if (cleanupSucceeded) {
                        sessionEpoch += 1L
                        _uiState.update {
                            it.copy(
                                session = DriveSessionState.Disconnected,
                                folderState = DriveFolderState.Disconnected,
                                authError = null,
                                cacheStats = stats,
                                statusBanner = DriveStatusBanner.CacheCleared,
                            )
                        }
                    } else {
                        val nextReason = if (artifactOutcome == DriveCleanupOutcome.Uncertain) {
                            DriveCleanupReason.StartupStorageUncertain
                        } else {
                            pending.reason
                        }
                        val nextError = if (nextReason == DriveCleanupReason.StartupStorageUncertain) {
                            DriveErrorCode.StartupStorageUncertain
                        } else {
                            DriveErrorCode.CleanupFailed
                        }
                        _uiState.update {
                            it.copy(
                                session = DriveSessionState.CleanupPending(reason = nextReason),
                                folderState = DriveFolderState.Disconnected,
                                authError = nextError,
                                cacheStats = stats,
                            )
                        }
                    }
                }
            } finally {
                synchronized(stateLock) { cleanupRetryRunning = false }
            }
        }
    }

    fun openFolder(folderItem: DriveItem) {
        if (folderItem.kind != DriveItemKind.Folder) return
        val current = _uiState.value
        if (current.session !is DriveSessionState.SignedIn) return
        if (current.breadcrumbs.size >= maxFolderDepth) {
            _uiState.update { it.copy(statusBanner = DriveStatusBanner.DepthLimitReached) }
            return
        }
        val targetFolderId = DriveFolderId(folderItem.id.value)
        if (current.breadcrumbs.any { it.folderId == targetFolderId }) {
            return
        }

        cancelPreviewInternal()
        _uiState.update {
            it.copy(
                breadcrumbs = it.breadcrumbs + DriveBreadcrumb(targetFolderId, folderItem.displayName),
                loadedSearchQuery = "",
                activeDetail = null,
            )
        }
        refreshCurrentFolder()
    }

    fun navigateToBreadcrumb(index: Int) {
        val current = _uiState.value
        if (index !in current.breadcrumbs.indices) return
        if (index == current.breadcrumbs.lastIndex && current.activeDetail == null) return

        cancelPreviewInternal()
        _uiState.update {
            it.copy(
                breadcrumbs = it.breadcrumbs.take(index + 1),
                loadedSearchQuery = "",
                activeDetail = null,
            )
        }
        if (current.session is DriveSessionState.SignedIn) {
            refreshCurrentFolder()
        }
    }

    fun navigateUpFolder(): Boolean {
        val current = _uiState.value
        if (current.breadcrumbs.size <= 1) return false
        navigateToBreadcrumb(current.breadcrumbs.lastIndex - 1)
        return true
    }

    fun refreshCurrentFolder() {
        val session = _uiState.value.session
        if (session !is DriveSessionState.SignedIn) {
            _uiState.update { it.copy(folderState = DriveFolderState.Disconnected) }
            return
        }
        val folderId = _uiState.value.currentFolderId

        val (epoch, opId, jobsToCancel) = synchronized(stateLock) {
            val newOpId = ++nextOpId
            activeFolderOpId = newOpId
            activePageOpId = 0L
            seenCursorsForFolder.clear()
            val toCancel = listOfNotNull(activeFolderJob, activePageJob)
            activePageJob = null
            Triple(sessionEpoch, newOpId, toCancel)
        }
        jobsToCancel.forEach { it.cancel() }

        _uiState.update {
            it.copy(
                folderState = DriveFolderState.Loading(folderId = folderId, progress = null),
                statusBanner = null,
            )
        }

        val job = scope.launch {
            try {
                val result = backend.loadFolderPage(
                    region = session.region,
                    folderId = folderId,
                    cursor = null,
                    onProgress = { progress ->
                        synchronized(stateLock) {
                            if (!isCurrentFolderLoadLocked(epoch, opId)) return@synchronized
                            _uiState.update { current ->
                                val state = current.folderState
                                if (state is DriveFolderState.Loading && state.folderId == folderId) {
                                    current.copy(folderState = state.copy(progress = progress))
                                } else {
                                    current
                                }
                            }
                        }
                    },
                )

                synchronized(stateLock) {
                    if (!isCurrentFolderLoadLocked(epoch, opId)) return@launch
                    activeFolderOpId = 0L
                    val updatedStats = cache.stats()
                    val nextState = when (result) {
                        is DriveFolderLoadResult.Disconnected -> DriveFolderState.Disconnected
                        is DriveFolderLoadResult.Empty -> DriveFolderState.Empty(folderId)
                        is DriveFolderLoadResult.Offline -> DriveFolderState.Offline(
                            folderId = folderId,
                            cachedItems = result.cachedItems.hydrateCacheFlags(cache),
                        )

                        is DriveFolderLoadResult.Failure -> DriveFolderState.Error(
                            folderId = folderId,
                            errorCode = result.errorCode,
                        )

                        is DriveFolderLoadResult.Success -> {
                            val deduped = result.page.items
                                .distinctBy { it.id }
                                .hydrateCacheFlags(cache)
                            if (deduped.size > maxLoadedItemsPerFolder) {
                                DriveFolderState.Error(
                                    folderId = folderId,
                                    errorCode = DriveErrorCode.LimitExceeded,
                                )
                            } else if (deduped.isEmpty()) {
                                DriveFolderState.Empty(folderId)
                            } else {
                                DriveFolderState.Ready(
                                    folderId = folderId,
                                    items = deduped,
                                    nextCursor = result.page.nextCursor,
                                )
                            }
                        }
                    }
                    _uiState.update { current ->
                        current.copy(
                            folderState = nextState,
                            cacheStats = updatedStats,
                        )
                    }
                }
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentFolderLoadLocked(epoch, opId)) {
                        activeFolderOpId = 0L
                        _uiState.update {
                            it.copy(
                                folderState = DriveFolderState.Empty(folderId),
                                statusBanner = DriveStatusBanner.Cancelled,
                            )
                        }
                    }
                }
                throw cancelled
            } catch (_: Throwable) {
                synchronized(stateLock) {
                    if (isCurrentFolderLoadLocked(epoch, opId)) {
                        activeFolderOpId = 0L
                        _uiState.update {
                            it.copy(
                                folderState = DriveFolderState.Error(
                                    folderId = folderId,
                                    errorCode = DriveErrorCode.LoadFailed,
                                ),
                            )
                        }
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (isCurrentFolderLoadLocked(epoch, opId)) {
                activeFolderJob = job
            }
        }
    }

    fun loadNextPage() {
        val current = _uiState.value
        val session = current.session as? DriveSessionState.SignedIn ?: return
        val ready = current.folderState as? DriveFolderState.Ready ?: return
        val cursor = ready.nextCursor ?: return
        if (ready.isLoadingMore) return

        val cursorKey = cursor.value
        if (cursorKey.isBlank() || cursorKey.length > MAX_CURSOR_LENGTH) {
            _uiState.update {
                it.copy(folderState = ready.copy(loadMoreError = DriveErrorCode.LoadFailed))
            }
            return
        }
        if (ready.items.size >= maxLoadedItemsPerFolder) {
            _uiState.update {
                it.copy(folderState = ready.copy(nextCursor = null, loadMoreError = DriveErrorCode.LimitExceeded))
            }
            return
        }

        val (epoch, opId, previousPageJob) = synchronized(stateLock) {
            if (!seenCursorsForFolder.add(cursorKey)) {
                _uiState.update {
                    it.copy(
                        folderState = ready.copy(
                            nextCursor = null,
                            loadMoreError = DriveErrorCode.PaginationLoopDetected,
                        ),
                    )
                }
                return
            }
            val newOpId = ++nextOpId
            activePageOpId = newOpId
            Triple(sessionEpoch, newOpId, activePageJob)
        }
        previousPageJob?.cancel()

        _uiState.update {
            it.copy(
                folderState = ready.copy(isLoadingMore = true, loadMoreError = null),
            )
        }

        val folderId = ready.folderId
        val job = scope.launch {
            try {
                val result = backend.loadFolderPage(
                    region = session.region,
                    folderId = folderId,
                    cursor = cursor,
                )
                synchronized(stateLock) {
                    if (!isCurrentPageLoadLocked(epoch, opId)) return@launch
                    activePageOpId = 0L
                    val latestReady = _uiState.value.folderState as? DriveFolderState.Ready ?: return@launch
                    if (latestReady.folderId != folderId) return@launch

                    when (result) {
                        is DriveFolderLoadResult.Success -> {
                            val nextCursor = result.page.nextCursor
                            if (nextCursor != null &&
                                (nextCursor.value == cursorKey || nextCursor.value in seenCursorsForFolder)
                            ) {
                                _uiState.update {
                                    it.copy(
                                        folderState = latestReady.copy(
                                            isLoadingMore = false,
                                            nextCursor = null,
                                            loadMoreError = DriveErrorCode.PaginationLoopDetected,
                                        ),
                                    )
                                }
                                return@launch
                            }
                            val existingIds = latestReady.items.mapTo(mutableSetOf()) { it.id }
                            val newItems = result.page.items
                                .filter { it.id !in existingIds }
                                .hydrateCacheFlags(cache)
                            val merged = latestReady.items + newItems
                            if (merged.size > maxLoadedItemsPerFolder) {
                                _uiState.update {
                                    it.copy(
                                        folderState = latestReady.copy(
                                            items = merged.take(maxLoadedItemsPerFolder),
                                            nextCursor = null,
                                            isLoadingMore = false,
                                            loadMoreError = DriveErrorCode.LimitExceeded,
                                        ),
                                        cacheStats = cache.stats(),
                                    )
                                }
                            } else {
                                _uiState.update {
                                    it.copy(
                                        folderState = latestReady.copy(
                                            items = merged,
                                            nextCursor = nextCursor,
                                            isLoadingMore = false,
                                            loadMoreError = null,
                                        ),
                                        cacheStats = cache.stats(),
                                    )
                                }
                            }
                        }

                        is DriveFolderLoadResult.Empty -> {
                            _uiState.update {
                                it.copy(
                                    folderState = latestReady.copy(
                                        nextCursor = null,
                                        isLoadingMore = false,
                                        loadMoreError = null,
                                    ),
                                )
                            }
                        }

                        is DriveFolderLoadResult.Offline -> {
                            seenCursorsForFolder.remove(cursorKey)
                            _uiState.update {
                                it.copy(
                                    folderState = latestReady.copy(
                                        isLoadingMore = false,
                                        loadMoreError = DriveErrorCode.Offline,
                                    ),
                                )
                            }
                        }

                        is DriveFolderLoadResult.Failure -> {
                            seenCursorsForFolder.remove(cursorKey)
                            _uiState.update {
                                it.copy(
                                    folderState = latestReady.copy(
                                        isLoadingMore = false,
                                        loadMoreError = result.errorCode,
                                    ),
                                )
                            }
                        }

                        is DriveFolderLoadResult.Disconnected -> {
                            _uiState.update {
                                it.copy(folderState = DriveFolderState.Disconnected)
                            }
                        }
                    }
                }
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentPageLoadLocked(epoch, opId)) {
                        activePageOpId = 0L
                        seenCursorsForFolder.remove(cursorKey)
                        val latestReady = _uiState.value.folderState as? DriveFolderState.Ready
                        if (latestReady != null && latestReady.folderId == folderId) {
                            _uiState.update {
                                it.copy(
                                    folderState = latestReady.copy(isLoadingMore = false),
                                    statusBanner = DriveStatusBanner.Cancelled,
                                )
                            }
                        }
                    }
                }
                throw cancelled
            } catch (_: Throwable) {
                synchronized(stateLock) {
                    if (isCurrentPageLoadLocked(epoch, opId)) {
                        activePageOpId = 0L
                        seenCursorsForFolder.remove(cursorKey)
                        val latestReady = _uiState.value.folderState as? DriveFolderState.Ready
                        if (latestReady != null && latestReady.folderId == folderId) {
                            _uiState.update {
                                it.copy(
                                    folderState = latestReady.copy(
                                        isLoadingMore = false,
                                        loadMoreError = DriveErrorCode.LoadFailed,
                                    ),
                                )
                            }
                        }
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (isCurrentPageLoadLocked(epoch, opId)) {
                activePageJob = job
            }
        }
    }

    fun cancelActiveFolderLoad() {
        val (jobsToCancel, wasLoading) = synchronized(stateLock) {
            val jobs = listOfNotNull(activeFolderJob, activePageJob)
            val hadActive = activeFolderOpId != 0L ||
                activePageOpId != 0L ||
                _uiState.value.folderState is DriveFolderState.Loading
            activeFolderJob = null
            activePageJob = null
            activeFolderOpId = 0L
            activePageOpId = 0L
            jobs to hadActive
        }
        jobsToCancel.forEach { it.cancel() }
        if (wasLoading && _uiState.value.session is DriveSessionState.SignedIn) {
            val folderId = _uiState.value.currentFolderId
            _uiState.update { current ->
                val nextFolderState = when (val state = current.folderState) {
                    is DriveFolderState.Ready -> state.copy(isLoadingMore = false)
                    else -> DriveFolderState.Empty(folderId)
                }
                current.copy(
                    folderState = nextFolderState,
                    statusBanner = DriveStatusBanner.Cancelled,
                )
            }
        }
    }

    fun openItem(item: DriveItem) {
        if (item.kind == DriveItemKind.Folder) {
            openFolder(item)
            return
        }
        val session = _uiState.value.session as? DriveSessionState.SignedIn ?: return

        if (item.previewCapability == DrivePreviewCapability.MetadataOnly ||
            item.kind == DriveItemKind.Unsupported
        ) {
            cancelPreviewInternal()
            _uiState.update {
                it.copy(
                    activeDetail = DriveDetailState(
                        item = item,
                        content = DrivePreviewContent.MetadataOnly,
                    ),
                )
            }
            return
        }

        val (epoch, opId, previousPreview) = synchronized(stateLock) {
            val newOpId = ++nextOpId
            activePreviewOpId = newOpId
            Triple(sessionEpoch, newOpId, activePreviewJob)
        }
        previousPreview?.cancel()

        _uiState.update {
            it.copy(
                activeDetail = DriveDetailState(
                    item = item,
                    content = DrivePreviewContent.Loading,
                ),
            )
        }

        val job = scope.launch {
            try {
                val result = backend.loadSafePreview(region = session.region, item = item)
                synchronized(stateLock) {
                    if (!isCurrentPreviewLocked(epoch, opId)) {
                        val curSession = _uiState.value.session
                        if (curSession is DriveSessionState.Disconnected ||
                            curSession is DriveSessionState.CleanupPending
                        ) {
                            cache.clearAll()
                        }
                        return@launch
                    }
                    activePreviewOpId = 0L
                    val content = when (result) {
                        is DrivePreviewLoadResult.Unsupported -> DrivePreviewContent.MetadataOnly
                        is DrivePreviewLoadResult.Failure -> DrivePreviewContent.Error(result.errorCode)
                        is DrivePreviewLoadResult.SafeImageReady -> {
                            val bytes = cache.openReadOnlyBytes(
                                cacheKey = result.cacheKey,
                                maxBytes = DriveSandboxCache.MAX_IMAGE_PREVIEW_BYTES,
                            )
                            if (bytes == null || bytes.isEmpty()) {
                                DrivePreviewContent.Error(DriveErrorCode.PreviewFailed)
                            } else {
                                DrivePreviewContent.SafeImage(cacheKey = result.cacheKey)
                            }
                        }

                        is DrivePreviewLoadResult.SafePlainTextReady -> {
                            val bytes = cache.openReadOnlyBytes(
                                cacheKey = result.cacheKey,
                                maxBytes = DriveSandboxCache.MAX_TEXT_PREVIEW_BYTES,
                            )
                            if (bytes == null) {
                                DrivePreviewContent.Error(DriveErrorCode.PreviewFailed)
                            } else {
                                DrivePreviewContent.SafePlainText(
                                    text = bytes.toString(Charsets.UTF_8),
                                    truncated = result.truncated,
                                )
                            }
                        }
                    }

                    val updatedItem = item.copy(
                        isCachedLocally = item.cacheKey != null && cache.contains(item.cacheKey),
                    )
                    _uiState.update { current ->
                        current.copy(
                            activeDetail = DriveDetailState(
                                item = updatedItem,
                                content = content,
                            ),
                            folderState = current.folderState.refreshCacheFlags(cache),
                            cacheStats = cache.stats(),
                        )
                    }
                }
            } catch (cancelled: CancellationException) {
                synchronized(stateLock) {
                    if (isCurrentPreviewLocked(epoch, opId)) {
                        activePreviewOpId = 0L
                        _uiState.update {
                            it.copy(
                                activeDetail = DriveDetailState(
                                    item = item,
                                    content = DrivePreviewContent.Error(DriveErrorCode.Cancelled),
                                ),
                                statusBanner = DriveStatusBanner.Cancelled,
                            )
                        }
                    }
                }
                throw cancelled
            } catch (_: Throwable) {
                synchronized(stateLock) {
                    if (isCurrentPreviewLocked(epoch, opId)) {
                        activePreviewOpId = 0L
                        _uiState.update {
                            it.copy(
                                activeDetail = DriveDetailState(
                                    item = item,
                                    content = DrivePreviewContent.Error(DriveErrorCode.PreviewFailed),
                                ),
                            )
                        }
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (isCurrentPreviewLocked(epoch, opId)) {
                activePreviewJob = job
            }
        }
    }

    fun retryActivePreview() {
        val item = _uiState.value.activeDetail?.item ?: return
        openItem(item)
    }

    fun cancelActivePreview() {
        val jobToCancel = synchronized(stateLock) {
            val job = activePreviewJob
            activePreviewJob = null
            activePreviewOpId = 0L
            job
        }
        jobToCancel?.cancel()
        _uiState.update { current ->
            val detail = current.activeDetail ?: return@update current
            if (detail.content is DrivePreviewContent.Loading) {
                current.copy(
                    activeDetail = detail.copy(
                        content = DrivePreviewContent.Error(DriveErrorCode.Cancelled),
                    ),
                    statusBanner = DriveStatusBanner.Cancelled,
                )
            } else {
                current
            }
        }
    }

    fun closeDetail() {
        cancelPreviewInternal()
        _uiState.update { it.copy(activeDetail = null) }
    }

    fun requestClearCache() {
        if (_uiState.value.cacheStats.fileCount > 0) {
            _uiState.update { it.copy(showClearCacheDialog = true) }
        }
    }

    fun dismissClearCacheDialog() {
        _uiState.update { it.copy(showClearCacheDialog = false) }
    }

    fun confirmClearCache() {
        cancelPreviewInternal()
        cache.clearAll()
        val updatedStats = cache.stats()
        _uiState.update { current ->
            current.copy(
                showClearCacheDialog = false,
                activeDetail = null,
                folderState = current.folderState.refreshCacheFlags(cache),
                cacheStats = updatedStats,
                statusBanner = DriveStatusBanner.CacheCleared,
            )
        }
    }

    private fun cancelPreviewInternal() {
        val jobToCancel = synchronized(stateLock) {
            val job = activePreviewJob
            activePreviewJob = null
            activePreviewOpId = 0L
            job
        }
        jobToCancel?.cancel()
    }

    private fun isCurrentAuthLocked(epoch: Long, opId: Long): Boolean =
        sessionEpoch == epoch && activeAuthOpId == opId

    private fun isCurrentFolderLoadLocked(epoch: Long, opId: Long): Boolean =
        sessionEpoch == epoch && activeFolderOpId == opId

    private fun isCurrentPageLoadLocked(epoch: Long, opId: Long): Boolean =
        sessionEpoch == epoch && activePageOpId == opId

    private fun isCurrentPreviewLocked(epoch: Long, opId: Long): Boolean =
        sessionEpoch == epoch && activePreviewOpId == opId

    private fun isCurrentLogoutLocked(epoch: Long, opId: Long): Boolean =
        sessionEpoch == epoch && activeLogoutOpId == opId

    companion object {
        const val DEFAULT_MAX_LOADED_ITEMS_PER_FOLDER: Int = 200
        const val DEFAULT_MAX_FOLDER_DEPTH: Int = 16
        const val MAX_CURSOR_LENGTH: Int = 512
        const val MAX_SEARCH_QUERY_LENGTH: Int = 100

        /**
         * Filters and sorts only the currently loaded items in a folder.
         * Folders are always grouped ahead of files for predictable file-browser scanning.
         */
        fun visibleItems(
            items: List<DriveItem>,
            sortOrder: DriveSortOrder,
            loadedSearchQuery: String,
        ): List<DriveItem> {
            val trimmed = loadedSearchQuery.trim()
            val filtered = if (trimmed.isEmpty()) {
                items
            } else {
                items.filter { it.displayName.contains(trimmed, ignoreCase = true) }
            }
            val comparator = when (sortOrder) {
                DriveSortOrder.NameAscending -> compareBy<DriveItem>(
                    { it.kind != DriveItemKind.Folder },
                    { it.displayName.lowercase() },
                    { it.id.value },
                )

                DriveSortOrder.NameDescending -> compareBy<DriveItem>(
                    { it.kind != DriveItemKind.Folder },
                ).thenByDescending { it.displayName.lowercase() }
                    .thenBy { it.id.value }

                DriveSortOrder.ModifiedNewest -> compareBy<DriveItem>(
                    { it.kind != DriveItemKind.Folder },
                ).thenByDescending { it.modifiedEpochMs ?: Long.MIN_VALUE }
                    .thenBy { it.displayName.lowercase() }

                DriveSortOrder.SizeLargest -> compareBy<DriveItem>(
                    { it.kind != DriveItemKind.Folder },
                ).thenByDescending { it.sizeBytes ?: -1L }
                    .thenBy { it.displayName.lowercase() }
            }
            return filtered.sortedWith(comparator)
        }

        private fun evaluateColdStartState(
            backend: DriveBackendGateway,
            cache: DriveSandboxCache,
        ): DriveUiState {
            val startupStorageState = runCatching { backend.inspectStartupStorageState() }
                .getOrElse { DriveStartupStorageState.Uncertain }
            val hasResidualCache = cache.stats().fileCount > 0 || cache.orphanTempFileCount() > 0

            val initialSession: DriveSessionState
            val initialAuthError: DriveErrorCode?
            when (startupStorageState) {
                DriveStartupStorageState.Uncertain -> {
                    cache.clearAll()
                    initialSession = DriveSessionState.CleanupPending(
                        reason = DriveCleanupReason.StartupStorageUncertain,
                    )
                    initialAuthError = DriveErrorCode.StartupStorageUncertain
                }

                DriveStartupStorageState.RequiresCleanup -> {
                    val artifactOutcome = runCatching { backend.clearPreviousSessionArtifacts() }
                        .getOrElse { DriveCleanupOutcome.Uncertain }
                    val cacheClean = cache.clearAll() &&
                        cache.stats().fileCount == 0 &&
                        cache.orphanTempFileCount() == 0
                    if (artifactOutcome == DriveCleanupOutcome.ConfirmedClean && cacheClean) {
                        initialSession = DriveSessionState.Disconnected
                        initialAuthError = null
                    } else if (artifactOutcome == DriveCleanupOutcome.Uncertain) {
                        initialSession = DriveSessionState.CleanupPending(
                            reason = DriveCleanupReason.StartupStorageUncertain,
                        )
                        initialAuthError = DriveErrorCode.StartupStorageUncertain
                    } else {
                        initialSession = DriveSessionState.CleanupPending(
                            reason = DriveCleanupReason.StartupCleanupFailed,
                        )
                        initialAuthError = DriveErrorCode.CleanupFailed
                    }
                }

                DriveStartupStorageState.Clean -> {
                    val cacheClean = if (hasResidualCache) {
                        cache.clearAll() &&
                            cache.stats().fileCount == 0 &&
                            cache.orphanTempFileCount() == 0
                    } else {
                        true
                    }
                    if (cacheClean) {
                        initialSession = DriveSessionState.Disconnected
                        initialAuthError = null
                    } else {
                        initialSession = DriveSessionState.CleanupPending(
                            reason = DriveCleanupReason.StartupCleanupFailed,
                        )
                        initialAuthError = DriveErrorCode.CleanupFailed
                    }
                }
            }

            return DriveUiState(
                session = initialSession,
                folderState = DriveFolderState.Disconnected,
                authError = initialAuthError,
                cacheStats = cache.stats(),
                isDebugFixtureBackend = backend.isDebugFixtureBackend,
                isSignInSupported = backend.isSignInSupported,
            )
        }

        private fun List<DriveItem>.hydrateCacheFlags(cache: DriveSandboxCache): List<DriveItem> {
            return map { item ->
                val cached = item.cacheKey != null && cache.contains(item.cacheKey)
                if (item.isCachedLocally == cached) item else item.copy(isCachedLocally = cached)
            }
        }

        private fun DriveFolderState.refreshCacheFlags(cache: DriveSandboxCache): DriveFolderState {
            return when (this) {
                is DriveFolderState.Ready -> copy(items = items.hydrateCacheFlags(cache))
                is DriveFolderState.Offline -> copy(cachedItems = cachedItems.hydrateCacheFlags(cache))
                else -> this
            }
        }
    }
}
