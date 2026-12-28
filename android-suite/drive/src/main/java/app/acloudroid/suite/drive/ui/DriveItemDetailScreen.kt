package app.acloudroid.suite.drive.ui

import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.Tag
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.components.SuiteErrorState
import app.acloudroid.suite.design.components.SuiteIconAction
import app.acloudroid.suite.design.components.SuiteListCell
import app.acloudroid.suite.design.components.SuiteLoadingState
import app.acloudroid.suite.design.components.SuiteSectionHeader
import app.acloudroid.suite.design.components.SuiteTopAppBar
import app.acloudroid.suite.design.theme.SuiteSpacing
import app.acloudroid.suite.drive.R
import app.acloudroid.suite.drive.model.DriveDetailState
import app.acloudroid.suite.drive.model.DrivePreviewContent
import app.acloudroid.suite.drive.storage.DriveSandboxCache

private const val MAX_SAFE_IMAGE_DECODE_PX = 2048

/**
 * Read-only file details and safe local preview screen.
 *
 * Security boundaries:
 * - Applies `FLAG_SECURE` while displayed.
 * - Never opens external viewers, never exports externally, never renders active HTML content.
 * - Reads bounded bytes from [DriveSandboxCache] by opaque cache key only.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DriveItemDetailScreen(
    detail: DriveDetailState,
    cache: DriveSandboxCache,
    onBack: () -> Unit,
    onCancelPreview: () -> Unit,
    onRetryPreview: () -> Unit,
    snackbarHost: @Composable () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    SecureWindowEffect()

    val item = detail.item
    val unknownLabel = stringResource(R.string.drive_meta_unknown)

    Scaffold(
        modifier = modifier
            .fillMaxSize()
            .testTag("drive_detail_screen"),
        snackbarHost = snackbarHost,
        topBar = {
            SuiteTopAppBar(
                title = item.displayName,
                subtitle = stringResource(R.string.drive_detail_title),
                navigationAction = SuiteIconAction(
                    icon = Icons.AutoMirrored.Rounded.ArrowBack,
                    contentDescriptionRes = R.string.drive_action_back,
                    onClick = onBack,
                ),
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(vertical = SuiteSpacing.sm),
            verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
        ) {
            SuiteSectionHeader(title = stringResource(R.string.drive_detail_section_preview))

            OutlinedCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = SuiteSpacing.md)
                    .testTag("drive_preview_card"),
                shape = MaterialTheme.shapes.large,
            ) {
                Column(
                    modifier = Modifier.padding(SuiteSpacing.md),
                    verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
                ) {
                    when (val content = detail.content) {
                        is DrivePreviewContent.Loading -> {
                            SuiteLoadingState(
                                title = stringResource(R.string.drive_preview_loading_title),
                                message = stringResource(R.string.drive_preview_loading_message),
                                onCancel = onCancelPreview,
                                cancelLabelRes = R.string.drive_action_cancel,
                            )
                        }

                        is DrivePreviewContent.SafeImage -> {
                            val bitmap = remember(content.cacheKey) {
                                decodeSafeBoundedBitmap(cache, content.cacheKey)
                            }
                            if (bitmap != null) {
                                Image(
                                    bitmap = bitmap,
                                    contentDescription = stringResource(
                                        R.string.drive_preview_image_cd,
                                        item.displayName,
                                    ),
                                    contentScale = ContentScale.Fit,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(min = 120.dp, max = 320.dp)
                                        .testTag("drive_preview_image"),
                                )
                            } else {
                                SuiteErrorState(
                                    title = stringResource(R.string.drive_preview_error_title),
                                    message = stringResource(R.string.drive_error_preview_failed),
                                    onRetry = onRetryPreview,
                                    retryLabelRes = R.string.drive_action_retry,
                                )
                            }
                        }

                        is DrivePreviewContent.SafePlainText -> {
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                shape = MaterialTheme.shapes.medium,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("drive_preview_text"),
                            ) {
                                Text(
                                    text = content.text,
                                    style = MaterialTheme.typography.bodySmall.copy(
                                        fontFamily = FontFamily.Monospace,
                                    ),
                                    modifier = Modifier.padding(SuiteSpacing.sm),
                                )
                            }
                            if (content.truncated) {
                                Text(
                                    text = stringResource(R.string.drive_preview_text_truncated_note),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }

                        is DrivePreviewContent.MetadataOnly -> {
                            Column(
                                modifier = Modifier.testTag("drive_preview_metadata_only"),
                                verticalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
                            ) {
                                Text(
                                    text = stringResource(R.string.drive_preview_metadata_only_title),
                                    style = MaterialTheme.typography.titleMedium,
                                )
                                Text(
                                    text = stringResource(R.string.drive_preview_metadata_only_message),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }

                        is DrivePreviewContent.Error -> {
                            SuiteErrorState(
                                title = stringResource(R.string.drive_preview_error_title),
                                message = stringResource(content.errorCode.toStringRes()),
                                onRetry = onRetryPreview,
                                retryLabelRes = R.string.drive_action_retry,
                            )
                        }
                    }

                    Text(
                        text = stringResource(R.string.drive_detail_readonly_note),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = SuiteSpacing.xs))

            SuiteSectionHeader(title = stringResource(R.string.drive_detail_section_metadata))
            SuiteListCell(
                headline = stringResource(R.string.drive_meta_name_label),
                supportingText = item.displayName,
                leadingIcon = Icons.Rounded.Description,
            )
            SuiteListCell(
                headline = stringResource(R.string.drive_meta_kind_label),
                supportingText = stringResource(item.kind.toLabelRes()),
                leadingIcon = Icons.Rounded.Info,
            )
            SuiteListCell(
                headline = stringResource(R.string.drive_meta_mime_label),
                supportingText = item.mimeType ?: unknownLabel,
                leadingIcon = Icons.Rounded.Lock,
            )
            SuiteListCell(
                headline = stringResource(R.string.drive_meta_size_label),
                supportingText = item.sizeBytes?.let(::formatByteSize) ?: unknownLabel,
                leadingIcon = Icons.Rounded.Storage,
            )
            SuiteListCell(
                headline = stringResource(R.string.drive_meta_modified_label),
                supportingText = item.modifiedLabel ?: unknownLabel,
                leadingIcon = Icons.Rounded.Schedule,
            )
            SuiteListCell(
                headline = stringResource(R.string.drive_meta_version_label),
                supportingText = item.versionTag ?: unknownLabel,
                leadingIcon = Icons.Rounded.Tag,
            )
            SuiteListCell(
                headline = stringResource(R.string.drive_meta_cache_label),
                supportingText = stringResource(
                    if (item.isCachedLocally) {
                        R.string.drive_meta_cache_present
                    } else {
                        R.string.drive_meta_cache_absent
                    },
                ),
                leadingIcon = Icons.Rounded.Storage,
            )
        }
    }
}

private fun decodeSafeBoundedBitmap(
    cache: DriveSandboxCache,
    cacheKey: String,
): ImageBitmap? {
    val bytes = cache.openReadOnlyBytes(
        cacheKey = cacheKey,
        maxBytes = DriveSandboxCache.MAX_IMAGE_PREVIEW_BYTES,
    ) ?: return null

    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
    if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
    if (bounds.outWidth > MAX_SAFE_IMAGE_DECODE_PX || bounds.outHeight > MAX_SAFE_IMAGE_DECODE_PX) {
        return null
    }

    val decoded = BitmapFactory.decodeByteArray(bytes, 0, bytes.size) ?: return null
    return decoded.asImageBitmap()
}
