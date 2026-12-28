package app.acloudroid.suite.photos.ui

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import app.acloudroid.suite.photos.R
import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosMediaFilter
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.model.PhotosStatusBanner

@StringRes
fun PhotosErrorCode.toStringRes(): Int = when (this) {
    PhotosErrorCode.BackendUnavailable -> R.string.photos_error_backend_unavailable
    PhotosErrorCode.ConsentRequired -> R.string.photos_error_consent_required
    PhotosErrorCode.InvalidCredentials -> R.string.photos_error_invalid_credentials
    PhotosErrorCode.InvalidTwoFactorCode -> R.string.photos_error_invalid_two_factor
    PhotosErrorCode.Offline -> R.string.photos_error_network_offline
    PhotosErrorCode.LoadFailed -> R.string.photos_error_load_failed
    PhotosErrorCode.ExportFailed -> R.string.photos_error_export_failed
    PhotosErrorCode.Cancelled -> R.string.photos_error_cancelled
    PhotosErrorCode.LogoutInProgress -> R.string.photos_error_logout_in_progress
    PhotosErrorCode.CleanupFailed -> R.string.photos_error_cleanup_failed
    PhotosErrorCode.StartupStorageUncertain -> R.string.photos_error_startup_storage_uncertain
}

@StringRes
fun PhotosStatusBanner.toStringRes(): Int = when (this) {
    PhotosStatusBanner.Cancelled -> R.string.photos_cancelled_banner
    PhotosStatusBanner.ExportSuccess -> R.string.photos_export_success
    PhotosStatusBanner.ExportCancelled -> R.string.photos_export_cancelled
    PhotosStatusBanner.ExportNotCached -> R.string.photos_export_not_cached
    PhotosStatusBanner.ExportFailed -> R.string.photos_export_failed
    PhotosStatusBanner.CacheCleared -> R.string.photos_cache_cleared_message
}

@StringRes
fun PhotosRegion.toShortLabelRes(): Int = when (this) {
    PhotosRegion.Global -> R.string.photos_region_short_global
    PhotosRegion.ChinaMainland -> R.string.photos_region_short_china
}

@StringRes
fun PhotosMediaFilter.toLabelRes(): Int = when (this) {
    PhotosMediaFilter.All -> R.string.photos_filter_all
    PhotosMediaFilter.PhotosOnly -> R.string.photos_filter_photos
    PhotosMediaFilter.VideosOnly -> R.string.photos_filter_videos
    PhotosMediaFilter.CachedOnly -> R.string.photos_filter_cached
}

@StringRes
fun PhotosDebugScenario.toLabelRes(): Int = when (this) {
    PhotosDebugScenario.Normal -> R.string.photos_debug_scenario_normal
    PhotosDebugScenario.Empty -> R.string.photos_debug_scenario_empty
    PhotosDebugScenario.Error -> R.string.photos_debug_scenario_error
    PhotosDebugScenario.Offline -> R.string.photos_debug_scenario_offline
    PhotosDebugScenario.SlowLoad -> R.string.photos_debug_scenario_slow
}

@Composable
fun formatByteSize(bytes: Long): String {
    val safeBytes = bytes.coerceAtLeast(0L)
    return when {
        safeBytes < 1024L -> stringResource(R.string.photos_size_bytes, safeBytes.toInt())
        safeBytes < 1024L * 1024L -> stringResource(
            R.string.photos_size_kilobytes,
            (safeBytes / 1024L).toInt().coerceAtLeast(1),
        )

        else -> stringResource(
            R.string.photos_size_megabytes,
            safeBytes.toDouble() / (1024.0 * 1024.0),
        )
    }
}
