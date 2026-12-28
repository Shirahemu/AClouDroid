package app.acloudroid.suite.drive.ui

import androidx.annotation.StringRes
import app.acloudroid.suite.drive.R
import app.acloudroid.suite.drive.model.DriveCleanupReason
import app.acloudroid.suite.drive.model.DriveDebugScenario
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveItemKind
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.model.DriveSortOrder
import app.acloudroid.suite.drive.model.DriveStatusBanner
import java.util.Locale

@StringRes
internal fun DriveErrorCode.toStringRes(): Int = when (this) {
    DriveErrorCode.BackendUnavailable -> R.string.drive_error_backend_unavailable
    DriveErrorCode.ConsentRequired -> R.string.drive_error_consent_required
    DriveErrorCode.InvalidCredentials -> R.string.drive_error_invalid_credentials
    DriveErrorCode.InvalidTwoFactorCode -> R.string.drive_error_invalid_two_factor
    DriveErrorCode.Offline -> R.string.drive_error_offline
    DriveErrorCode.LoadFailed -> R.string.drive_error_load_failed
    DriveErrorCode.PreviewFailed -> R.string.drive_error_preview_failed
    DriveErrorCode.PreviewUnsupported -> R.string.drive_error_preview_unsupported
    DriveErrorCode.PreviewTooLarge -> R.string.drive_error_preview_too_large
    DriveErrorCode.Cancelled -> R.string.drive_error_cancelled
    DriveErrorCode.LogoutInProgress -> R.string.drive_error_logout_in_progress
    DriveErrorCode.CleanupFailed -> R.string.drive_error_cleanup_failed
    DriveErrorCode.StartupStorageUncertain -> R.string.drive_error_startup_uncertain
    DriveErrorCode.SessionExpired -> R.string.drive_error_session_expired
    DriveErrorCode.PaginationLoopDetected -> R.string.drive_error_pagination_loop
    DriveErrorCode.LimitExceeded -> R.string.drive_error_limit_exceeded
}

@StringRes
internal fun DriveStatusBanner.toStringRes(): Int = when (this) {
    DriveStatusBanner.Cancelled -> R.string.drive_banner_cancelled
    DriveStatusBanner.CacheCleared -> R.string.drive_banner_cache_cleared
    DriveStatusBanner.DepthLimitReached -> R.string.drive_banner_depth_limit
}

@StringRes
internal fun DriveRegion.toShortLabelRes(): Int = when (this) {
    DriveRegion.Global -> R.string.drive_region_global_label
    DriveRegion.ChinaMainland -> R.string.drive_region_china_label
}

@StringRes
internal fun DriveSortOrder.toLabelRes(): Int = when (this) {
    DriveSortOrder.NameAscending -> R.string.drive_sort_name_asc
    DriveSortOrder.NameDescending -> R.string.drive_sort_name_desc
    DriveSortOrder.ModifiedNewest -> R.string.drive_sort_modified
    DriveSortOrder.SizeLargest -> R.string.drive_sort_size
}

@StringRes
internal fun DriveDebugScenario.toLabelRes(): Int = when (this) {
    DriveDebugScenario.Normal -> R.string.drive_debug_scenario_normal
    DriveDebugScenario.Empty -> R.string.drive_debug_scenario_empty
    DriveDebugScenario.Error -> R.string.drive_debug_scenario_error
    DriveDebugScenario.Offline -> R.string.drive_debug_scenario_offline
    DriveDebugScenario.SlowLoad -> R.string.drive_debug_scenario_slow
}

@StringRes
internal fun DriveItemKind.toLabelRes(): Int = when (this) {
    DriveItemKind.Folder -> R.string.drive_item_folder_label
    DriveItemKind.File -> R.string.drive_item_file_label
    DriveItemKind.Unsupported -> R.string.drive_item_unsupported_label
}

@StringRes
internal fun DriveCleanupReason.toMessageRes(): Int = when (this) {
    DriveCleanupReason.StartupStorageUncertain -> R.string.drive_cleanup_startup_uncertain_message
    DriveCleanupReason.StartupCleanupFailed -> R.string.drive_cleanup_startup_failed_message
    DriveCleanupReason.LogoutCleanupFailed -> R.string.drive_cleanup_pending_message
}

internal fun formatByteSize(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val kb = 1024.0
    val mb = kb * 1024.0
    val gb = mb * 1024.0
    return when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / kb)
        bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f MB", bytes / mb)
        else -> String.format(Locale.US, "%.2f GB", bytes / gb)
    }
}
