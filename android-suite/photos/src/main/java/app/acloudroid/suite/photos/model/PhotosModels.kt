package app.acloudroid.suite.photos.model

import androidx.compose.runtime.Immutable
import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteThemeMode

enum class PhotosDestination(val id: String) {
    Gallery("gallery"),
    Albums("albums"),
    Account("account"),
}

enum class PhotosRegion {
    Global,
    ChinaMainland,
}

enum class PhotosMediaType {
    Photo,
    Video,
}

enum class PhotosMediaFilter {
    All,
    PhotosOnly,
    VideosOnly,
    CachedOnly,
}

enum class PhotosDebugScenario {
    Normal,
    Empty,
    Error,
    Offline,
    SlowLoad,
}

@Immutable
data class PhotosAuthAttemptHandle(
    val ownerId: String,
    val attemptId: String,
    val generation: Long,
) {
    init {
        require(ownerId.isNotBlank()) { "Auth attempt ownerId must not be blank" }
        require(attemptId.isNotBlank()) { "Auth attempt ID must not be blank" }
        require(generation >= 0L) { "Auth attempt generation must be non-negative" }
    }

    override fun toString(): String = "PhotosAuthAttemptHandle(generation=$generation)"
}

enum class PhotosMediaVariant {
    Thumbnail,
    Preview,
}

/**
 * Opaque media handle aligned with the draft JNI contract (`owner + generation + token + variant`).
 * Never carries filesystem paths or signed CDN URLs; `toString()` redacts opaque fields.
 */
@Immutable
data class PhotosMediaHandle(
    val ownerId: String,
    val generation: Long,
    val token: String,
    val variant: PhotosMediaVariant,
) {
    init {
        require(ownerId.isNotBlank()) { "Media handle ownerId must not be blank" }
        require(generation >= 0L) { "Media handle generation must be non-negative" }
        require(token.isNotBlank()) { "Media handle token must not be blank" }
    }

    override fun toString(): String =
        "PhotosMediaHandle(generation=$generation, variant=$variant)"
}

/**
 * Bridge-level session state vocabulary aligned with the draft JNI contract (`SessionStateKind`).
 */
enum class PhotosBridgeSessionStateKind {
    SignedOut,
    Active,
    Expired,
    LoggedOut,
    CleanupPending,
}

/**
 * Sanitized domain error codes mapped strictly to localized string resources.
 * Raw exceptions, HTTP payloads, and credentials are never placed into UI state.
 */
enum class PhotosErrorCode {
    BackendUnavailable,
    ConsentRequired,
    InvalidCredentials,
    InvalidTwoFactorCode,
    StaleAuthAttempt,
    SessionExpired,
    Offline,
    LoadFailed,
    Cancelled,
    LogoutInProgress,
    CleanupFailed,
    StartupStorageUncertain,
    CommitUncertain,
}

@Immutable
data class PhotosMediaItem(
    val id: String,
    val displayName: String,
    val contentDescription: String,
    val sectionId: String,
    val sectionTitle: String,
    val capturedLabel: String,
    val mediaType: PhotosMediaType,
    val mimeType: String,
    val widthPx: Int,
    val heightPx: Int,
    val durationLabel: String? = null,
    val aspectRatio: Float = 1f,
    val cacheKey: String,
    val mediaHandle: PhotosMediaHandle? = null,
    val isCachedLocally: Boolean = false,
    val accentSeed: Int = 0,
)

@Immutable
data class PhotosAlbum(
    val id: String,
    val title: String,
    val itemIds: List<String>,
    val isSystemCollection: Boolean = false,
    val coverAccentSeed: Int = 0,
)

@Immutable
data class PhotosLibrarySnapshot(
    val items: List<PhotosMediaItem>,
    val albums: List<PhotosAlbum>,
)

/**
 * Startup probe result reported by the session-storage boundary (implemented outside the UI
 * module in a later Keystore/JNI PR). Cold start never auto-restores an Apple session.
 */
enum class PhotosStartupStorageState {
    /** Verified clean: no previous ciphertext, key material, or residual session state. */
    Clean,

    /** Previous session artifacts exist and must be confirmed cleared before explicit sign-in. */
    RequiresCleanup,

    /** Storage state could not be verified; fail-closed into CleanupPending until retry succeeds. */
    Uncertain,
}

enum class PhotosCleanupOutcome {
    ConfirmedClean,
    Failed,
    Uncertain,
}

enum class PhotosCleanupReason {
    StartupStorageUncertain,
    StartupCleanupFailed,
    LogoutCleanupFailed,
    CommitUncertain,
}

@Immutable
sealed interface PhotosSessionState {
    /**
     * Cold-start storage/cache verification is running off the UI thread.
     * Fail-closed: sign-in and library access are blocked until verification completes.
     */
    data object Initializing : PhotosSessionState

    data object Disconnected : PhotosSessionState

    data object Authenticating : PhotosSessionState

    @Immutable
    data class TwoFactorRequired(
        val region: PhotosRegion,
        val attemptHandle: PhotosAuthAttemptHandle,
    ) : PhotosSessionState

    @Immutable
    data class VerifyingTwoFactor(
        val region: PhotosRegion,
        val attemptHandle: PhotosAuthAttemptHandle,
    ) : PhotosSessionState

    @Immutable
    data class SignedIn(
        val region: PhotosRegion,
        val ownerId: String,
        val generation: Long,
        val displayLabel: String? = null,
        val isSyntheticFixture: Boolean = false,
    ) : PhotosSessionState

    data object LoggingOut : PhotosSessionState

    @Immutable
    data class CleanupPending(
        val reason: PhotosCleanupReason,
    ) : PhotosSessionState
}

@Immutable
sealed interface PhotosLibraryState {
    data object Disconnected : PhotosLibraryState

    @Immutable
    data class Loading(val progress: Float? = null) : PhotosLibraryState

    @Immutable
    data class Ready(val snapshot: PhotosLibrarySnapshot) : PhotosLibraryState

    data object Empty : PhotosLibraryState

    @Immutable
    data class Offline(val cachedSnapshot: PhotosLibrarySnapshot? = null) : PhotosLibraryState

    @Immutable
    data class Error(val errorCode: PhotosErrorCode) : PhotosLibraryState
}

@Immutable
data class PhotosViewerState(
    val mediaIds: List<String>,
    val currentIndex: Int,
    val showMetadata: Boolean = false,
    val isZoomedIn: Boolean = false,
) {
    val currentMediaId: String?
        get() = mediaIds.getOrNull(currentIndex)

    val hasPrevious: Boolean
        get() = currentIndex > 0

    val hasNext: Boolean
        get() = currentIndex in 0 until (mediaIds.size - 1)
}

@Immutable
data class PhotosAppearanceState(
    val themeMode: SuiteThemeMode = SuiteThemeMode.System,
    val dynamicColor: Boolean = true,
    val contrastMode: SuiteContrastMode = SuiteContrastMode.Standard,
)

@Immutable
data class PhotosCacheStats(
    val fileCount: Int = 0,
    val totalBytes: Long = 0L,
)

enum class PhotosStatusBanner {
    Cancelled,
    CacheCleared,
}

@Immutable
data class PhotosUiState(
    val selectedDestination: PhotosDestination = PhotosDestination.Gallery,
    val session: PhotosSessionState = PhotosSessionState.Disconnected,
    val library: PhotosLibraryState = PhotosLibraryState.Disconnected,
    val selectedFilter: PhotosMediaFilter = PhotosMediaFilter.All,
    val selectedMediaIds: Set<String> = emptySet(),
    val selectionMode: Boolean = false,
    val activeAlbumId: String? = null,
    val viewer: PhotosViewerState? = null,
    val consentGranted: Boolean = false,
    val selectedRegion: PhotosRegion = PhotosRegion.Global,
    val authError: PhotosErrorCode? = null,
    val statusBanner: PhotosStatusBanner? = null,
    val showLogoutDialog: Boolean = false,
    val showClearCacheDialog: Boolean = false,
    val appearance: PhotosAppearanceState = PhotosAppearanceState(),
    val cacheStats: PhotosCacheStats = PhotosCacheStats(),
    val isDebugFixtureBackend: Boolean = false,
    val debugScenario: PhotosDebugScenario = PhotosDebugScenario.Normal,
)
