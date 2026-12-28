package app.acloudroid.suite.photos.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.OfflinePin
import androidx.compose.material.icons.rounded.Photo
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material.icons.rounded.ZoomIn
import androidx.compose.material.icons.rounded.ZoomOut
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.components.SuiteIconAction
import app.acloudroid.suite.design.components.SuiteLayoutPolicy
import app.acloudroid.suite.design.components.SuiteListCell
import app.acloudroid.suite.design.components.SuiteTopAppBar
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.design.theme.SuiteSpacing
import app.acloudroid.suite.photos.R
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosMediaType
import app.acloudroid.suite.photos.model.PhotosViewerState
import app.acloudroid.suite.photos.storage.PhotosSandboxCache

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MediaViewerScreen(
    viewer: PhotosViewerState,
    item: PhotosMediaItem,
    cache: PhotosSandboxCache,
    onClose: () -> Unit,
    onPrevious: () -> Unit,
    onNext: () -> Unit,
    onToggleMetadata: () -> Unit,
    onToggleZoom: () -> Unit,
    onExportSaf: (PhotosMediaItem) -> Unit,
    snackbarHost: @Composable () -> Unit,
    modifier: Modifier = Modifier,
) {
    val positionText = stringResource(
        R.string.photos_viewer_position,
        viewer.currentIndex + 1,
        viewer.mediaIds.size,
    )

    Scaffold(
        modifier = modifier
            .fillMaxSize()
            .testTag("photos_media_viewer"),
        contentWindowInsets = WindowInsets.safeDrawing,
        snackbarHost = snackbarHost,
        topBar = {
            SuiteTopAppBar(
                title = item.displayName,
                subtitle = positionText,
                navigationAction = SuiteIconAction(
                    icon = Icons.AutoMirrored.Rounded.ArrowBack,
                    contentDescriptionRes = R.string.photos_action_close,
                    onClick = onClose,
                ),
                actions = listOf(
                    SuiteIconAction(
                        icon = if (viewer.isZoomedIn) Icons.Rounded.ZoomOut else Icons.Rounded.ZoomIn,
                        contentDescriptionRes = R.string.photos_action_zoom_toggle,
                        onClick = onToggleZoom,
                    ),
                    SuiteIconAction(
                        icon = Icons.Rounded.Info,
                        contentDescriptionRes = R.string.photos_action_toggle_info,
                        onClick = onToggleMetadata,
                    ),
                ),
            )
        },
        bottomBar = {
            ViewerBottomControls(
                viewer = viewer,
                item = item,
                onPrevious = onPrevious,
                onNext = onNext,
                onExportSaf = { onExportSaf(item) },
            )
        },
    ) { innerPadding ->
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            val isExpanded = SuiteLayoutPolicy.resolveWindowSize(maxWidth.value.toInt()) == SuiteWindowSize.Expanded
            if (isExpanded) {
                Row(
                    modifier = Modifier.fillMaxSize(),
                    horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.md),
                ) {
                    ViewerMediaCanvas(
                        item = item,
                        cache = cache,
                        isZoomedIn = viewer.isZoomedIn,
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight(),
                    )
                    if (viewer.showMetadata) {
                        ViewerMetadataPanel(
                            item = item,
                            modifier = Modifier
                                .width(340.dp)
                                .fillMaxHeight()
                                .padding(end = SuiteSpacing.md, top = SuiteSpacing.sm, bottom = SuiteSpacing.sm),
                        )
                    }
                }
            } else {
                Column(modifier = Modifier.fillMaxSize()) {
                    ViewerMediaCanvas(
                        item = item,
                        cache = cache,
                        isZoomedIn = viewer.isZoomedIn,
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth(),
                    )
                    if (viewer.showMetadata) {
                        ViewerMetadataPanel(
                            item = item,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(SuiteSpacing.md),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ViewerMediaCanvas(
    item: PhotosMediaItem,
    cache: PhotosSandboxCache,
    isZoomedIn: Boolean,
    modifier: Modifier = Modifier,
) {
    val scale = if (isZoomedIn) 1.75f else 1f
    Box(
        modifier = modifier
            .padding(SuiteSpacing.md),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            shape = MaterialTheme.shapes.large,
            color = MaterialTheme.colorScheme.surfaceContainerLowest,
        ) {
            Box(modifier = Modifier.fillMaxSize()) {
                SandboxMediaPreview(
                    item = item,
                    cache = cache,
                    contentScale = ContentScale.Fit,
                    showUncachedLabel = !item.isCachedLocally,
                    modifier = Modifier
                        .fillMaxSize()
                        .graphicsLayer(
                            scaleX = scale,
                            scaleY = scale,
                        ),
                )

                Row(
                    modifier = Modifier
                        .align(Alignment.TopStart)
                        .padding(SuiteSpacing.sm),
                    horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
                ) {
                    ViewerBadgeChip(
                        icon = if (item.mediaType == PhotosMediaType.Video) {
                            Icons.Rounded.Videocam
                        } else {
                            Icons.Rounded.Photo
                        },
                        label = stringResource(
                            if (item.mediaType == PhotosMediaType.Video) {
                                R.string.photos_viewer_video_badge
                            } else {
                                R.string.photos_viewer_photo_badge
                            },
                        ),
                    )
                    if (item.isCachedLocally) {
                        ViewerBadgeChip(
                            icon = Icons.Rounded.OfflinePin,
                            label = stringResource(R.string.photos_viewer_cached_badge),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ViewerBadgeChip(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
) {
    Surface(
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.92f),
        contentColor = MaterialTheme.colorScheme.onSurface,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = SuiteSpacing.xs, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Icon(imageVector = icon, contentDescription = null)
            Text(text = label, style = MaterialTheme.typography.labelMedium)
        }
    }
}

@Composable
private fun ViewerBottomControls(
    viewer: PhotosViewerState,
    item: PhotosMediaItem,
    onPrevious: () -> Unit,
    onNext: () -> Unit,
    onExportSaf: () -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainer,
        tonalElevation = 2.dp,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = SuiteSpacing.md, vertical = SuiteSpacing.sm),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs)) {
                IconButton(
                    onClick = onPrevious,
                    enabled = viewer.hasPrevious,
                    modifier = Modifier
                        .sizeIn(minWidth = SuiteSpacing.minTouchTarget, minHeight = SuiteSpacing.minTouchTarget)
                        .testTag("photos_viewer_previous"),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowLeft,
                        contentDescription = stringResource(R.string.photos_action_previous_item),
                    )
                }
                IconButton(
                    onClick = onNext,
                    enabled = viewer.hasNext,
                    modifier = Modifier
                        .sizeIn(minWidth = SuiteSpacing.minTouchTarget, minHeight = SuiteSpacing.minTouchTarget)
                        .testTag("photos_viewer_next"),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                        contentDescription = stringResource(R.string.photos_action_next_item),
                    )
                }
            }

            Button(
                onClick = onExportSaf,
                enabled = item.isCachedLocally && !viewer.isExporting,
                modifier = Modifier
                    .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                    .testTag("photos_viewer_export_button"),
            ) {
                if (viewer.isExporting) {
                    CircularProgressIndicator(
                        strokeWidth = 2.dp,
                        modifier = Modifier.sizeIn(maxWidth = 18.dp, maxHeight = 18.dp),
                    )
                    Spacer(modifier = Modifier.width(SuiteSpacing.xs))
                    Text(text = stringResource(R.string.photos_export_in_progress))
                } else {
                    Icon(imageVector = Icons.Rounded.Download, contentDescription = null)
                    Spacer(modifier = Modifier.width(SuiteSpacing.xs))
                    Text(text = stringResource(R.string.photos_action_export_saf))
                }
            }
        }
    }
}

@Composable
private fun ViewerMetadataPanel(
    item: PhotosMediaItem,
    modifier: Modifier = Modifier,
) {
    OutlinedCard(
        modifier = modifier.testTag("photos_viewer_metadata_panel"),
        shape = MaterialTheme.shapes.large,
    ) {
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .padding(SuiteSpacing.md),
            verticalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            Text(
                text = stringResource(R.string.photos_viewer_metadata_heading),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() },
            )
            HorizontalDivider()
            SuiteListCell(
                headline = stringResource(R.string.photos_viewer_meta_filename),
                supportingText = item.displayName,
            )
            SuiteListCell(
                headline = stringResource(R.string.photos_viewer_meta_captured),
                supportingText = item.capturedLabel,
            )
            SuiteListCell(
                headline = stringResource(R.string.photos_viewer_meta_dimensions),
                supportingText = stringResource(
                    R.string.photos_viewer_meta_dimensions_value,
                    item.widthPx,
                    item.heightPx,
                ),
            )
            SuiteListCell(
                headline = stringResource(R.string.photos_viewer_meta_media_type),
                supportingText = stringResource(
                    if (item.mediaType == PhotosMediaType.Video) {
                        R.string.photos_viewer_video_badge
                    } else {
                        R.string.photos_viewer_photo_badge
                    },
                ),
            )
            SuiteListCell(
                headline = stringResource(R.string.photos_viewer_meta_cache_state),
                supportingText = stringResource(
                    if (item.isCachedLocally) {
                        R.string.photos_viewer_cached_badge
                    } else {
                        R.string.photos_viewer_not_cached_badge
                    },
                ),
            )
            Text(
                text = stringResource(R.string.photos_viewer_export_description),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = SuiteSpacing.md, vertical = SuiteSpacing.xs),
            )
        }
    }
}
