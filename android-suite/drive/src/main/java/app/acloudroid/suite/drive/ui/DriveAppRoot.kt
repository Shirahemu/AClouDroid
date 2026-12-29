package app.acloudroid.suite.drive.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.ViewList
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.GridView
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import app.acloudroid.suite.design.components.SuiteAppShell
import app.acloudroid.suite.design.components.SuiteDestination
import app.acloudroid.suite.design.components.SuiteDestructiveConfirmDialog
import app.acloudroid.suite.design.components.SuiteIconAction
import app.acloudroid.suite.design.components.SuiteTopAppBar
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.design.theme.SuiteTheme
import app.acloudroid.suite.drive.R
import app.acloudroid.suite.drive.model.DriveDestination
import app.acloudroid.suite.drive.model.DriveFolderState
import app.acloudroid.suite.drive.model.DriveSessionState
import app.acloudroid.suite.drive.model.DriveViewMode
import app.acloudroid.suite.drive.state.DriveAppController
import app.acloudroid.suite.drive.storage.DriveSandboxCache

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DriveAppRoot(
    controller: DriveAppController,
    cache: DriveSandboxCache,
    windowSizeOverride: SuiteWindowSize? = null,
    applyEdgeToEdge: Boolean = true,
) {
    val uiState by controller.uiState.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }

    val bannerText = uiState.statusBanner?.let { stringResource(it.toStringRes()) }
    LaunchedEffect(uiState.statusBanner, bannerText) {
        if (bannerText != null) {
            snackbarHostState.showSnackbar(bannerText)
            controller.dismissBanner()
        }
    }

    val canNavigateBackInFiles = uiState.selectedDestination == DriveDestination.Files &&
        (uiState.activeDetail != null || uiState.breadcrumbs.size > 1)
    BackHandler(enabled = canNavigateBackInFiles) {
        if (uiState.activeDetail != null) {
            controller.closeDetail()
        } else {
            controller.navigateUpFolder()
        }
    }

    SuiteTheme(
        themeMode = uiState.appearance.themeMode,
        dynamicColor = uiState.appearance.dynamicColor,
        contrastMode = uiState.appearance.contrastMode,
        applyEdgeToEdge = applyEdgeToEdge,
    ) {
        val activeDetail = uiState.activeDetail
        if (activeDetail != null) {
            DriveItemDetailScreen(
                detail = activeDetail,
                cache = cache,
                onBack = controller::closeDetail,
                onCancelPreview = controller::cancelActivePreview,
                onRetryPreview = controller::retryActivePreview,
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            )
        } else {
            val destinations = remember {
                listOf(
                    SuiteDestination(
                        id = DriveDestination.Files.id,
                        labelRes = R.string.drive_nav_files,
                        contentDescriptionRes = R.string.drive_nav_files_cd,
                        icon = Icons.Rounded.Folder,
                    ),
                    SuiteDestination(
                        id = DriveDestination.Account.id,
                        labelRes = R.string.drive_nav_account,
                        contentDescriptionRes = R.string.drive_nav_account_cd,
                        icon = Icons.Rounded.AccountCircle,
                    ),
                )
            }

            val currentBreadcrumb = uiState.breadcrumbs.lastOrNull()
            val topBarTitle = when (uiState.selectedDestination) {
                DriveDestination.Files -> {
                    currentBreadcrumb?.title ?: stringResource(R.string.drive_app_name)
                }

                DriveDestination.Account -> stringResource(R.string.drive_nav_account)
            }

            val currentSession = uiState.session
            val topBarSubtitle = when {
                uiState.folderState is DriveFolderState.Offline ->
                    stringResource(R.string.drive_shell_subtitle_offline)

                currentSession is DriveSessionState.SignedIn && currentSession.isSyntheticFixture ->
                    stringResource(R.string.drive_shell_subtitle_debug_fixture)

                currentSession is DriveSessionState.Disconnected ->
                    stringResource(R.string.drive_shell_subtitle_disconnected)

                else -> null
            }

            val navigationAction = if (uiState.selectedDestination == DriveDestination.Files &&
                uiState.breadcrumbs.size > 1
            ) {
                SuiteIconAction(
                    icon = Icons.AutoMirrored.Rounded.ArrowBack,
                    contentDescriptionRes = R.string.drive_action_back,
                    onClick = { controller.navigateUpFolder() },
                )
            } else {
                null
            }

            val topBarActions = buildList {
                if (uiState.selectedDestination == DriveDestination.Files &&
                    uiState.session is DriveSessionState.SignedIn
                ) {
                    val isList = uiState.viewMode == DriveViewMode.List
                    add(
                        SuiteIconAction(
                            icon = if (isList) {
                                Icons.Rounded.GridView
                            } else {
                                Icons.AutoMirrored.Rounded.ViewList
                            },
                            contentDescriptionRes = if (isList) {
                                R.string.drive_action_view_grid
                            } else {
                                R.string.drive_action_view_list
                            },
                            onClick = {
                                controller.setViewMode(
                                    if (isList) DriveViewMode.Grid else DriveViewMode.List,
                                )
                            },
                        ),
                    )
                    add(
                        SuiteIconAction(
                            icon = Icons.Rounded.Refresh,
                            contentDescriptionRes = R.string.drive_action_refresh,
                            onClick = controller::refreshCurrentFolder,
                            enabled = uiState.folderState !is DriveFolderState.Loading,
                        ),
                    )
                }
            }

            SuiteAppShell(
                destinations = destinations,
                selectedDestinationId = uiState.selectedDestination.id,
                onDestinationSelected = { destination ->
                    DriveDestination.entries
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
                        DriveDestination.Files -> DriveFilesScreen(
                            uiState = uiState,
                            onBreadcrumbClick = controller::navigateToBreadcrumb,
                            onSortOrderSelected = controller::setSortOrder,
                            onSearchQueryChanged = controller::updateLoadedSearchQuery,
                            onClearSearch = controller::clearLoadedSearchQuery,
                            onItemClick = controller::openItem,
                            onLoadMore = controller::loadNextPage,
                            onRefresh = controller::refreshCurrentFolder,
                            onCancelLoad = controller::cancelActiveFolderLoad,
                            onOpenAccount = { controller.selectDestination(DriveDestination.Account) },
                        )

                        DriveDestination.Account -> DriveAccountScreen(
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
                title = stringResource(R.string.drive_logout_dialog_title),
                message = stringResource(R.string.drive_logout_dialog_message),
                impactNote = stringResource(R.string.drive_logout_dialog_impact),
                confirmLabelRes = R.string.drive_logout_dialog_confirm,
                onConfirm = controller::confirmLogout,
                onDismiss = controller::dismissLogoutDialog,
            )
        }

        if (uiState.showClearCacheDialog) {
            SuiteDestructiveConfirmDialog(
                title = stringResource(R.string.drive_cache_clear_dialog_title),
                message = stringResource(R.string.drive_cache_clear_dialog_message),
                impactNote = stringResource(R.string.drive_cache_clear_dialog_impact),
                confirmLabelRes = R.string.drive_cache_clear_action,
                onConfirm = controller::confirmClearCache,
                onDismiss = controller::dismissClearCacheDialog,
            )
        }
    }
}
