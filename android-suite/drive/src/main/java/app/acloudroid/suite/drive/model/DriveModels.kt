package app.acloudroid.suite.drive.model

import androidx.compose.runtime.Immutable
import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteThemeMode

/**
 * Opaque node identifier. Never treated as a filesystem path or trusted URL.
 */
@JvmInline
value class DriveNodeId(val value: String)

/**
 * Opaque folder identifier. Never treated as a filesystem path or trusted URL.
 */
@JvmInline
value class DriveFolderId(val value: String)

/**
 * Opaque bounded pagination cursor.
 */
@JvmInline
value class DriveCursor(val value: String)

enum class DriveDestination(val id: String) {
    Files("files"),
    Account("account"),
}

enum class DriveRegion {
    Global,
    ChinaMainland,
}

enum class DriveItemKind {
    Folder,
    File,
    Unsupported,
}

enum class DrivePreviewCapability {
    SafeImage,
    SafePlainText,
    MetadataOnly,
}

enum class DriveSortOrder {
    NameAscending,
    NameDescending,
    ModifiedNewest,
    SizeLargest,
}

enum class DriveViewMode {
    List,
    Grid,
}

enum class DriveDebugScenario {
    Normal,
    Empty,
    Error,
    Offline,
    SlowLoad,
}

/**
 * Sanitized domain error codes mapped strictly to localized English string resources.
 * Raw exceptions, server payloads, and credentials are never placed into UI state.
 */
enum class DriveErrorCode {
    BackendUnavailable,
    ConsentRequired,
    InvalidCredentials,
    InvalidTwoFactorCode,
    Offline,
    LoadFailed,
    PreviewFailed,
    PreviewUnsupported,
    PreviewTooLarge,
    Cancelled,
    LogoutInProgress,
    CleanupFailed,
    StartupStorageUncertain,
    SessionExpired,
    PaginationLoopDetected,
    LimitExceeded,
}

@Immutable
data class DriveItem(
    val id: DriveNodeId,
    val parentId: DriveFolderId,
    val kind: DriveItemKind,
    val displayName: String,
    val sizeBytes: Long? = null,
    val mimeType: String? = null,
    val modifiedEpochMs: Long? = null,
    val modifiedLabel: String? = null,
    val versionTag: String? = null,
    val previewCapability: DrivePreviewCapability = DrivePreviewCapability.MetadataOnly,
    val cacheKey: String? = null,
    val isCachedLocally: Boolean = false,
)

@Immutable
data class DriveBreadcrumb(
    val folderId: DriveFolderId,
    val title: String?,
)

@Immutable
data class DrivePage(
    val folderId: DriveFolderId,
    val items: List<DriveItem>,
    val nextCursor: DriveCursor? = null,
)

/**
 * Startup probe result reported by the session-storage boundary.
 * Cold start never auto-restores an authenticated session.
 */
enum class DriveStartupStorageState {
    /** Verified clean: no previous ciphertext, key material, or residual session state. */
    Clean,

    /** Previous session artifacts exist and must be confirmed cleared before explicit sign-in. */
    RequiresCleanup,

    /** Storage state could not be verified; fail-closed into CleanupPending until retry succeeds. */
    Uncertain,
}

enum class DriveCleanupOutcome {
    ConfirmedClean,
    Failed,
    Uncertain,
}

enum class DriveCleanupReason {
    StartupStorageUncertain,
    StartupCleanupFailed,
    LogoutCleanupFailed,
}

@Immutable
sealed interface DriveSessionState {
    data object Disconnected : DriveSessionState

    data object Authenticating : DriveSessionState

    @Immutable
    data class TwoFactorRequired(
        val region: DriveRegion,
    ) : DriveSessionState

    @Immutable
    data class VerifyingTwoFactor(
        val region: DriveRegion,
    ) : DriveSessionState

    @Immutable
    data class SignedIn(
        val region: DriveRegion,
        val displayLabel: String? = null,
        val isSyntheticFixture: Boolean = false,
    ) : DriveSessionState

    data object LoggingOut : DriveSessionState

    @Immutable
    data class CleanupPending(
        val reason: DriveCleanupReason,
    ) : DriveSessionState
}

@Immutable
sealed interface DriveFolderState {
    data object Disconnected : DriveFolderState

    @Immutable
    data class Loading(
        val folderId: DriveFolderId,
        val progress: Float? = null,
    ) : DriveFolderState

    @Immutable
    data class Ready(
        val folderId: DriveFolderId,
        val items: List<DriveItem>,
        val nextCursor: DriveCursor? = null,
        val isLoadingMore: Boolean = false,
        val loadMoreError: DriveErrorCode? = null,
    ) : DriveFolderState

    @Immutable
    data class Empty(
        val folderId: DriveFolderId,
    ) : DriveFolderState

    @Immutable
    data class Offline(
        val folderId: DriveFolderId,
        val cachedItems: List<DriveItem> = emptyList(),
    ) : DriveFolderState

    @Immutable
    data class Error(
        val folderId: DriveFolderId,
        val errorCode: DriveErrorCode,
    ) : DriveFolderState
}

@Immutable
sealed interface DrivePreviewContent {
    data object Loading : DrivePreviewContent

    @Immutable
    data class SafeImage(
        val cacheKey: String,
    ) : DrivePreviewContent

    @Immutable
    data class SafePlainText(
        val text: String,
        val truncated: Boolean = false,
    ) : DrivePreviewContent

    data object MetadataOnly : DrivePreviewContent

    @Immutable
    data class Error(
        val errorCode: DriveErrorCode,
    ) : DrivePreviewContent
}

@Immutable
data class DriveDetailState(
    val item: DriveItem,
    val content: DrivePreviewContent,
)

@Immutable
data class DriveAppearanceState(
    val themeMode: SuiteThemeMode = SuiteThemeMode.System,
    val dynamicColor: Boolean = true,
    val contrastMode: SuiteContrastMode = SuiteContrastMode.Standard,
)

@Immutable
data class DriveCacheStats(
    val fileCount: Int = 0,
    val totalBytes: Long = 0L,
)

enum class DriveStatusBanner {
    Cancelled,
    CacheCleared,
    DepthLimitReached,
}

@Immutable
data class DriveUiState(
    val selectedDestination: DriveDestination = DriveDestination.Files,
    val session: DriveSessionState = DriveSessionState.Disconnected,
    val folderState: DriveFolderState = DriveFolderState.Disconnected,
    val breadcrumbs: List<DriveBreadcrumb> = listOf(DriveBreadcrumb(ROOT_FOLDER_ID, null)),
    val sortOrder: DriveSortOrder = DriveSortOrder.NameAscending,
    val viewMode: DriveViewMode = DriveViewMode.List,
    val loadedSearchQuery: String = "",
    val activeDetail: DriveDetailState? = null,
    val consentGranted: Boolean = false,
    val selectedRegion: DriveRegion = DriveRegion.Global,
    val authError: DriveErrorCode? = null,
    val statusBanner: DriveStatusBanner? = null,
    val showLogoutDialog: Boolean = false,
    val showClearCacheDialog: Boolean = false,
    val appearance: DriveAppearanceState = DriveAppearanceState(),
    val cacheStats: DriveCacheStats = DriveCacheStats(),
    val isDebugFixtureBackend: Boolean = false,
    val isSignInSupported: Boolean = false,
    val debugScenario: DriveDebugScenario = DriveDebugScenario.Normal,
) {
    val currentFolderId: DriveFolderId
        get() = breadcrumbs.lastOrNull()?.folderId ?: ROOT_FOLDER_ID

    companion object {
        val ROOT_FOLDER_ID: DriveFolderId = DriveFolderId("root")
    }
}
