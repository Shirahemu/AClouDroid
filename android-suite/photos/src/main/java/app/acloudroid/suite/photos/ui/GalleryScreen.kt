package app.acloudroid.suite.photos.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.components.SuiteActionButton
import app.acloudroid.suite.design.components.SuiteEmptyState
import app.acloudroid.suite.design.components.SuiteErrorState
import app.acloudroid.suite.design.components.SuiteLoadingState
import app.acloudroid.suite.design.components.SuiteMediaGrid
import app.acloudroid.suite.design.components.SuiteMediaGridSection
import app.acloudroid.suite.design.components.SuiteMediaTileState
import app.acloudroid.suite.design.components.SuiteOfflineState
import app.acloudroid.suite.design.theme.SuiteSpacing
import app.acloudroid.suite.photos.R
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosLibraryState
import app.acloudroid.suite.photos.model.PhotosMediaFilter
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosMediaType
import app.acloudroid.suite.photos.model.PhotosUiState
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosSandboxCache

@Composable
fun GalleryScreen(
    uiState: PhotosUiState,
    cache: PhotosSandboxCache,
    onSelectFilter: (PhotosMediaFilter) -> Unit,
    onItemClick: (mediaId: String, visibleOrderedIds: List<String>) -> Unit,
    onItemLongClick: (mediaId: String) -> Unit,
    onRefresh: () -> Unit,
    onCancelLoad: () -> Unit,
    onOpenAccount: () -> Unit,
    modifier: Modifier = Modifier,
) {
    when (val library = uiState.library) {
        is PhotosLibraryState.Disconnected -> {
            SuiteEmptyState(
                modifier = modifier
                    .fillMaxSize()
                    .testTag("photos_gallery_disconnected"),
                icon = Icons.Rounded.PhotoLibrary,
                title = stringResource(R.string.photos_disconnected_gallery_title),
                message = stringResource(R.string.photos_disconnected_gallery_message),
                primaryAction = SuiteActionButton(
                    labelRes = R.string.photos_action_open_account,
                    onClick = onOpenAccount,
                ),
            )
        }

        is PhotosLibraryState.Loading -> {
            SuiteLoadingState(
                modifier = modifier.fillMaxSize(),
                title = stringResource(R.string.photos_loading_gallery_title),
                message = stringResource(R.string.photos_loading_gallery_message),
                progress = library.progress,
                onCancel = onCancelLoad,
                cancelLabelRes = R.string.photos_action_cancel,
            )
        }

        is PhotosLibraryState.Empty -> {
            SuiteEmptyState(
                modifier = modifier.fillMaxSize(),
                icon = Icons.Rounded.PhotoLibrary,
                title = stringResource(R.string.photos_empty_gallery_title),
                message = stringResource(R.string.photos_empty_gallery_message),
                primaryAction = SuiteActionButton(
                    labelRes = R.string.photos_action_refresh,
                    onClick = onRefresh,
                ),
            )
        }

        is PhotosLibraryState.Error -> {
            SuiteErrorState(
                modifier = modifier.fillMaxSize(),
                message = stringResource(library.errorCode.toStringRes()),
                onRetry = onRefresh,
                retryLabelRes = R.string.photos_action_retry,
                secondaryAction = SuiteActionButton(
                    labelRes = R.string.photos_action_open_account,
                    onClick = onOpenAccount,
                ),
            )
        }

        is PhotosLibraryState.Offline -> {
            val cached = library.cachedSnapshot
            if (cached == null || cached.items.isEmpty()) {
                SuiteOfflineState(
                    modifier = modifier.fillMaxSize(),
                    title = stringResource(R.string.photos_offline_gallery_title),
                    message = stringResource(R.string.photos_offline_gallery_message),
                    onRetry = onRefresh,
                    retryLabelRes = R.string.photos_action_retry,
                )
            } else {
                Column(modifier = modifier.fillMaxSize()) {
                    OfflineCachedBanner(onRetry = onRefresh)
                    GalleryGridContent(
                        snapshot = cached,
                        filter = uiState.selectedFilter,
                        selectedIds = uiState.selectedMediaIds,
                        selectionMode = uiState.selectionMode,
                        cache = cache,
                        onSelectFilter = onSelectFilter,
                        onItemClick = onItemClick,
                        onItemLongClick = onItemLongClick,
                        onRefresh = onRefresh,
                    )
                }
            }
        }

        is PhotosLibraryState.Ready -> {
            GalleryGridContent(
                snapshot = library.snapshot,
                filter = uiState.selectedFilter,
                selectedIds = uiState.selectedMediaIds,
                selectionMode = uiState.selectionMode,
                cache = cache,
                onSelectFilter = onSelectFilter,
                onItemClick = onItemClick,
                onItemLongClick = onItemLongClick,
                onRefresh = onRefresh,
                modifier = modifier,
            )
        }
    }
}

@Composable
private fun OfflineCachedBanner(
    onRetry: () -> Unit,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("photos_offline_cached_banner"),
        color = MaterialTheme.colorScheme.secondaryContainer,
        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = SuiteSpacing.md, vertical = SuiteSpacing.xs),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
        ) {
            Icon(imageVector = Icons.Rounded.CloudOff, contentDescription = null)
            Text(
                text = stringResource(R.string.photos_shell_subtitle_offline),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onRetry) {
                Text(text = stringResource(R.string.photos_action_retry))
            }
        }
    }
}

@Composable
private fun GalleryGridContent(
    snapshot: PhotosLibrarySnapshot,
    filter: PhotosMediaFilter,
    selectedIds: Set<String>,
    selectionMode: Boolean,
    cache: PhotosSandboxCache,
    onSelectFilter: (PhotosMediaFilter) -> Unit,
    onItemClick: (mediaId: String, visibleOrderedIds: List<String>) -> Unit,
    onItemLongClick: (mediaId: String) -> Unit,
    onRefresh: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val filteredItems = remember(snapshot.items, filter) {
        PhotosAppController.filterItems(snapshot.items, filter)
    }
    val itemLookup = remember(filteredItems) { filteredItems.associateBy { it.id } }
    val orderedIds = remember(filteredItems) { filteredItems.map { it.id } }
    val sections = remember(filteredItems, selectedIds, selectionMode) {
        buildMediaSections(
            items = filteredItems,
            selectedIds = selectedIds,
            selectionMode = selectionMode,
        )
    }

    Column(modifier = modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = SuiteSpacing.md, vertical = SuiteSpacing.xs)
                .testTag("photos_filter_row"),
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            PhotosMediaFilter.entries.forEach { candidate ->
                FilterChip(
                    selected = candidate == filter,
                    onClick = { onSelectFilter(candidate) },
                    label = { Text(text = stringResource(candidate.toLabelRes())) },
                    modifier = Modifier.testTag("photos_filter_${candidate.name.lowercase()}"),
                )
            }
        }

        if (sections.isEmpty()) {
            SuiteEmptyState(
                modifier = Modifier.fillMaxSize(),
                icon = Icons.Rounded.PhotoLibrary,
                title = stringResource(R.string.photos_empty_gallery_title),
                message = stringResource(R.string.photos_empty_gallery_message),
                primaryAction = SuiteActionButton(
                    labelRes = R.string.photos_action_refresh,
                    onClick = onRefresh,
                ),
            )
        } else {
            SuiteMediaGrid(
                sections = sections,
                contentPadding = PaddingValues(SuiteSpacing.xs),
                tileSpacing = 4.dp,
                onItemClick = { tile -> onItemClick(tile.id, orderedIds) },
                onItemLongClick = { tile -> onItemLongClick(tile.id) },
                mediaContent = { tile ->
                    val item = itemLookup[tile.id]
                    if (item != null) {
                        SandboxMediaPreview(
                            item = item,
                            cache = cache,
                            showUncachedLabel = !item.isCachedLocally,
                        )
                    }
                },
            )
        }
    }
}

internal fun buildMediaSections(
    items: List<PhotosMediaItem>,
    selectedIds: Set<String>,
    selectionMode: Boolean,
): List<SuiteMediaGridSection> {
    if (items.isEmpty()) return emptyList()
    return items
        .groupBy { it.sectionId to it.sectionTitle }
        .map { (sectionKey, sectionItems) ->
            SuiteMediaGridSection(
                id = sectionKey.first,
                headerTitle = sectionKey.second,
                items = sectionItems.map { item ->
                    SuiteMediaTileState(
                        id = item.id,
                        contentDescription = item.contentDescription,
                        aspectRatio = item.aspectRatio,
                        durationLabel = item.durationLabel,
                        isSelected = item.id in selectedIds,
                        selectionMode = selectionMode,
                        isOfflineAvailable = item.isCachedLocally,
                        isVideo = item.mediaType == PhotosMediaType.Video,
                    )
                },
            )
        }
}
