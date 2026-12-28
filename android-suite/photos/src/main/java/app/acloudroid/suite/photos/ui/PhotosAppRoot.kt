package app.acloudroid.suite.photos.ui

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.CheckBox
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Collections
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import app.acloudroid.suite.design.components.SuiteAppShell
import app.acloudroid.suite.design.components.SuiteDestination
import app.acloudroid.suite.design.components.SuiteDestructiveConfirmDialog
import app.acloudroid.suite.design.components.SuiteIconAction
import app.acloudroid.suite.design.components.SuiteTopAppBar
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.design.theme.SuiteTheme
import app.acloudroid.suite.photos.R
import app.acloudroid.suite.photos.model.PhotosDestination
import app.acloudroid.suite.photos.model.PhotosLibraryState
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosSessionState
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosExportOutcome
import app.acloudroid.suite.photos.storage.PhotosSafExporter
import app.acloudroid.suite.photos.storage.PhotosSandboxCache

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PhotosAppRoot(
    controller: PhotosAppController,
    cache: PhotosSandboxCache,
    windowSizeOverride: SuiteWindowSize? = null,
    applyEdgeToEdge: Boolean = true,
) {
    val uiState by controller.uiState.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current

    var pendingExportItem by remember { mutableStateOf<PhotosMediaItem?>(null) }
    val createDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*"),
    ) { targetUri ->
        val item = pendingExportItem
        pendingExportItem = null
        if (item == null) return@rememberLauncherForActivityResult
        if (targetUri == null) {
            controller.runExport { PhotosExportOutcome.Cancelled }
        } else {
            controller.runExport {
                PhotosSafExporter.exportCachedItem(
                    contentResolver = context.contentResolver,
                    cache = cache,
                    cacheKey = item.cacheKey,
                    targetUri = targetUri,
                )
            }
        }
    }

    val bannerText = uiState.statusBanner?.let { stringResource(it.toStringRes()) }
    LaunchedEffect(uiState.statusBanner, bannerText) {
        if (bannerText != null) {
            snackbarHostState.showSnackbar(bannerText)
            controller.dismissBanner()
        }
    }

    BackHandler(enabled = uiState.viewer != null || uiState.activeAlbumId != null || uiState.selectionMode) {
        when {
            uiState.viewer != null -> controller.closeViewer()
            uiState.activeAlbumId != null -> controller.closeAlbum()
            uiState.selectionMode -> controller.clearSelection()
        }
    }

    SuiteTheme(
        themeMode = uiState.appearance.themeMode,
        dynamicColor = uiState.appearance.dynamicColor,
        contrastMode = uiState.appearance.contrastMode,
        applyEdgeToEdge = applyEdgeToEdge,
    ) {
        val snapshot = PhotosAppController.resolveSnapshot(uiState.library)
        val viewer = uiState.viewer
        val viewerItem = viewer?.currentMediaId?.let { id ->
            snapshot?.items?.firstOrNull { it.id == id }
        }

        if (viewer != null && viewerItem != null) {
            MediaViewerScreen(
                viewer = viewer,
                item = viewerItem,
                cache = cache,
                onClose = controller::closeViewer,
                onPrevious = controller::viewerPrevious,
                onNext = controller::viewerNext,
                onToggleMetadata = controller::toggleViewerMetadata,
                onToggleZoom = controller::toggleViewerZoom,
                onExportSaf = { item ->
                    if (!item.isCachedLocally) {
                        controller.runExport { PhotosExportOutcome.NotCached }
                    } else {
                        pendingExportItem = item
                        createDocumentLauncher.launch(
                            PhotosSandboxCache.sanitizeExportFilename(item.displayName),
                        )
                    }
                },
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            )
        } else {
            val destinations = remember {
                listOf(
                    SuiteDestination(
                        id = PhotosDestination.Gallery.id,
                        labelRes = R.string.photos_nav_gallery,
                        contentDescriptionRes = R.string.photos_nav_gallery_cd,
                        icon = Icons.Rounded.PhotoLibrary,
                    ),
                    SuiteDestination(
                        id = PhotosDestination.Albums.id,
                        labelRes = R.string.photos_nav_albums,
                        contentDescriptionRes = R.string.photos_nav_albums_cd,
                        icon = Icons.Rounded.Collections,
                    ),
                    SuiteDestination(
                        id = PhotosDestination.Account.id,
                        labelRes = R.string.photos_nav_account,
                        contentDescriptionRes = R.string.photos_nav_account_cd,
                        icon = Icons.Rounded.AccountCircle,
                    ),
                )
            }

            val activeAlbum = if (uiState.selectedDestination == PhotosDestination.Albums) {
                uiState.activeAlbumId?.let { id -> snapshot?.albums?.firstOrNull { it.id == id } }
            } else {
                null
            }

            val topBarTitle = when {
                uiState.selectionMode -> pluralStringResource(
                    id = R.plurals.photos_selected_count,
                    count = uiState.selectedMediaIds.size,
                    uiState.selectedMediaIds.size,
                )

                activeAlbum != null -> activeAlbum.title
                uiState.selectedDestination == PhotosDestination.Gallery ->
                    stringResource(R.string.photos_app_name)

                uiState.selectedDestination == PhotosDestination.Albums ->
                    stringResource(R.string.photos_nav_albums)

                else -> stringResource(R.string.photos_nav_account)
            }

            val currentSession = uiState.session
            val topBarSubtitle = when {
                uiState.selectionMode -> null
                uiState.library is PhotosLibraryState.Offline ->
                    stringResource(R.string.photos_shell_subtitle_offline)

                currentSession is PhotosSessionState.SignedIn && currentSession.isSyntheticFixture ->
                    stringResource(R.string.photos_shell_subtitle_debug_fixture)

                currentSession is PhotosSessionState.Disconnected ->
                    stringResource(R.string.photos_shell_subtitle_disconnected)

                else -> null
            }

            val navigationAction = when {
                uiState.selectionMode -> SuiteIconAction(
                    icon = Icons.Rounded.Close,
                    contentDescriptionRes = R.string.photos_action_clear_selection,
                    onClick = controller::clearSelection,
                )

                activeAlbum != null -> SuiteIconAction(
                    icon = Icons.AutoMirrored.Rounded.ArrowBack,
                    contentDescriptionRes = R.string.photos_action_back,
                    onClick = controller::closeAlbum,
                )

                else -> null
            }

            val topBarActions = buildList {
                if (uiState.selectedDestination == PhotosDestination.Gallery &&
                    (uiState.library is PhotosLibraryState.Ready || uiState.library is PhotosLibraryState.Offline)
                ) {
                    add(
                        SuiteIconAction(
                            icon = Icons.Rounded.CheckBox,
                            contentDescriptionRes = R.string.photos_action_toggle_selection,
                            onClick = controller::toggleSelectionMode,
                        ),
                    )
                }
                if (uiState.selectedDestination != PhotosDestination.Account &&
                    uiState.session is PhotosSessionState.SignedIn
                ) {
                    add(
                        SuiteIconAction(
                            icon = Icons.Rounded.Refresh,
                            contentDescriptionRes = R.string.photos_action_refresh,
                            onClick = controller::refreshLibrary,
                            enabled = uiState.library !is PhotosLibraryState.Loading,
                        ),
                    )
                }
            }

            SuiteAppShell(
                destinations = destinations,
                selectedDestinationId = uiState.selectedDestination.id,
                onDestinationSelected = { destination ->
                    PhotosDestination.entries
                        .firstOrNull { it.id == destination.id }
                        ?.let(controller::selectDestination)
                },
                windowSizeOverride = windowSizeOverride,
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                topBar = {
                    SuiteTopAppBar(
                        title = topBarTitle,
                        subtitle = topBarSubtitle,
                        navigationAction = navigationAction,
                        actions = topBarActions,
                    )
                },
            ) { innerPadding ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding),
                ) {
                    when (uiState.selectedDestination) {
                        PhotosDestination.Gallery -> GalleryScreen(
                            uiState = uiState,
                            cache = cache,
                            onSelectFilter = controller::selectFilter,
                            onItemClick = controller::onMediaTileClick,
                            onItemLongClick = controller::onMediaTileLongClick,
                            onRefresh = controller::refreshLibrary,
                            onCancelLoad = controller::cancelActiveLoad,
                            onOpenAccount = { controller.selectDestination(PhotosDestination.Account) },
                        )

                        PhotosDestination.Albums -> AlbumsScreen(
                            uiState = uiState,
                            cache = cache,
                            onOpenAlbum = controller::openAlbum,
                            onItemClick = controller::onMediaTileClick,
                            onRefresh = controller::refreshLibrary,
                            onCancelLoad = controller::cancelActiveLoad,
                            onOpenAccount = { controller.selectDestination(PhotosDestination.Account) },
                        )

                        PhotosDestination.Account -> AccountScreen(
                            uiState = uiState,
                            onConsentChanged = controller::setConsentGranted,
                            onRegionSelected = controller::selectRegion,
                            onStartSignIn = controller::startSignIn,
                            onSubmitTwoFactor = controller::submitTwoFactorCode,
                            onCancelAuth = controller::cancelActiveAuth,
                            onRequestLogout = controller::requestLogout,
                            onRetryLogoutCleanup = controller::retryLogoutCleanup,
                            onThemeModeChanged = controller::setThemeMode,
                            onDynamicColorChanged = controller::setDynamicColor,
                            onContrastModeChanged = controller::setContrastMode,
                            onRequestClearCache = controller::requestClearCache,
                            onSelectDebugScenario = controller::selectDebugScenario,
                        )
                    }
                }
            }
        }

        if (uiState.showLogoutDialog) {
            SuiteDestructiveConfirmDialog(
                title = stringResource(R.string.photos_logout_dialog_title),
                message = stringResource(R.string.photos_logout_dialog_message),
                impactNote = stringResource(R.string.photos_logout_dialog_impact),
                confirmLabelRes = R.string.photos_logout_dialog_confirm,
                onConfirm = controller::confirmLogout,
                onDismiss = controller::dismissLogoutDialog,
            )
        }

        if (uiState.showClearCacheDialog) {
            SuiteDestructiveConfirmDialog(
                title = stringResource(R.string.photos_cache_clear_dialog_title),
                message = stringResource(R.string.photos_cache_clear_dialog_message),
                impactNote = stringResource(R.string.photos_cache_clear_dialog_impact),
                confirmLabelRes = R.string.photos_cache_clear_action,
                onConfirm = controller::confirmClearCache,
                onDismiss = controller::dismissClearCacheDialog,
            )
        }
    }
}
