package app.acloudroid.suite.photos.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Collections
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.components.SuiteActionButton
import app.acloudroid.suite.design.components.SuiteEmptyState
import app.acloudroid.suite.design.components.SuiteErrorState
import app.acloudroid.suite.design.components.SuiteLayoutPolicy
import app.acloudroid.suite.design.components.SuiteLoadingState
import app.acloudroid.suite.design.components.SuiteMediaGrid
import app.acloudroid.suite.design.components.SuiteOfflineState
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.design.theme.SuiteSpacing
import app.acloudroid.suite.photos.R
import app.acloudroid.suite.photos.model.PhotosAlbum
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosLibraryState
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosUiState
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosSandboxCache

@Composable
fun AlbumsScreen(
    uiState: PhotosUiState,
    cache: PhotosSandboxCache,
    onOpenAlbum: (String) -> Unit,
    onItemClick: (mediaId: String, visibleOrderedIds: List<String>) -> Unit,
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
                    .testTag("photos_albums_disconnected"),
                icon = Icons.Rounded.Collections,
                title = stringResource(R.string.photos_disconnected_albums_title),
                message = stringResource(R.string.photos_disconnected_albums_message),
                primaryAction = SuiteActionButton(
                    labelRes = R.string.photos_action_open_account,
                    onClick = onOpenAccount,
                ),
            )
        }

        is PhotosLibraryState.Loading -> {
            SuiteLoadingState(
                modifier = modifier.fillMaxSize(),
                title = stringResource(R.string.photos_loading_albums_title),
                message = stringResource(R.string.photos_loading_albums_message),
                progress = library.progress,
                onCancel = onCancelLoad,
                cancelLabelRes = R.string.photos_action_cancel,
            )
        }

        is PhotosLibraryState.Empty -> {
            SuiteEmptyState(
                modifier = modifier.fillMaxSize(),
                icon = Icons.Rounded.Collections,
                title = stringResource(R.string.photos_empty_albums_title),
                message = stringResource(R.string.photos_empty_albums_message),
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
            )
        }

        is PhotosLibraryState.Offline -> {
            SuiteOfflineState(
                modifier = modifier.fillMaxSize(),
                title = stringResource(R.string.photos_offline_albums_title),
                message = stringResource(R.string.photos_offline_albums_message),
                onRetry = onRefresh,
                retryLabelRes = R.string.photos_action_retry,
            )
        }

        is PhotosLibraryState.Ready -> {
            val activeAlbum = uiState.activeAlbumId?.let { id ->
                library.snapshot.albums.firstOrNull { it.id == id }
            }
            if (activeAlbum != null) {
                AlbumDetailContent(
                    snapshot = library.snapshot,
                    album = activeAlbum,
                    cache = cache,
                    onItemClick = onItemClick,
                    modifier = modifier,
                )
            } else {
                AlbumCollectionGrid(
                    snapshot = library.snapshot,
                    cache = cache,
                    onOpenAlbum = onOpenAlbum,
                    onRefresh = onRefresh,
                    modifier = modifier,
                )
            }
        }
    }
}

@Composable
private fun AlbumCollectionGrid(
    snapshot: PhotosLibrarySnapshot,
    cache: PhotosSandboxCache,
    onOpenAlbum: (String) -> Unit,
    onRefresh: () -> Unit,
    modifier: Modifier = Modifier,
) {
    if (snapshot.albums.isEmpty()) {
        SuiteEmptyState(
            modifier = modifier.fillMaxSize(),
            icon = Icons.Rounded.Collections,
            title = stringResource(R.string.photos_empty_albums_title),
            message = stringResource(R.string.photos_empty_albums_message),
            primaryAction = SuiteActionButton(
                labelRes = R.string.photos_action_refresh,
                onClick = onRefresh,
            ),
        )
        return
    }

    val itemsById = remember(snapshot.items) { snapshot.items.associateBy { it.id } }

    BoxWithConstraints(modifier = modifier.fillMaxSize()) {
        val columns = when (SuiteLayoutPolicy.resolveWindowSize(maxWidth.value.toInt())) {
            SuiteWindowSize.Compact -> 2
            SuiteWindowSize.Medium -> 3
            SuiteWindowSize.Expanded -> 4
        }

        LazyVerticalGrid(
            columns = GridCells.Fixed(columns),
            contentPadding = PaddingValues(SuiteSpacing.md),
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
            verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
            modifier = Modifier
                .fillMaxSize()
                .testTag("photos_albums_grid"),
        ) {
            items(
                items = snapshot.albums,
                key = { it.id },
            ) { album ->
                val coverItem = album.itemIds.firstOrNull()?.let { itemsById[it] }
                AlbumCard(
                    album = album,
                    coverItem = coverItem,
                    cache = cache,
                    onClick = { onOpenAlbum(album.id) },
                )
            }
        }
    }
}

@Composable
private fun AlbumCard(
    album: PhotosAlbum,
    coverItem: PhotosMediaItem?,
    cache: PhotosSandboxCache,
    onClick: () -> Unit,
) {
    val coverDescription = stringResource(R.string.photos_album_cover_cd, album.title)
    val countLabel = pluralStringResource(
        id = R.plurals.photos_album_item_count,
        count = album.itemIds.size,
        album.itemIds.size,
    )
    val badgeLabel = stringResource(
        if (album.isSystemCollection) {
            R.string.photos_album_system_badge
        } else {
            R.string.photos_album_user_badge
        },
    )

    val combinedDescription = listOf(coverDescription, countLabel).joinToString(separator = ", ")

    ElevatedCard(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("photos_album_card_${album.id}")
            .clickable(role = Role.Button, onClick = onClick)
            .semantics(mergeDescendants = true) {
                contentDescription = combinedDescription
            },
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.elevatedCardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
        ),
    ) {
        Column {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .aspectRatio(1.25f),
            ) {
                if (coverItem != null) {
                    SandboxMediaPreview(
                        item = coverItem,
                        cache = cache,
                    )
                } else {
                    val gradient = placeholderGradient(
                        seed = album.coverAccentSeed,
                        primary = MaterialTheme.colorScheme.surfaceContainerHigh,
                        secondary = MaterialTheme.colorScheme.secondaryContainer,
                        tertiary = MaterialTheme.colorScheme.primaryContainer,
                    )
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(Brush.linearGradient(gradient)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.FolderOpen,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(36.dp),
                        )
                    }
                }

                Surface(
                    modifier = Modifier
                        .align(Alignment.TopStart)
                        .padding(SuiteSpacing.xs),
                    shape = MaterialTheme.shapes.small,
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.88f),
                    contentColor = MaterialTheme.colorScheme.onSurface,
                ) {
                    Text(
                        text = badgeLabel,
                        style = MaterialTheme.typography.labelSmall,
                        modifier = Modifier.padding(horizontal = SuiteSpacing.xs, vertical = 2.dp),
                    )
                }
            }

            Column(
                modifier = Modifier.padding(SuiteSpacing.sm),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = album.title,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = countLabel,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
private fun AlbumDetailContent(
    snapshot: PhotosLibrarySnapshot,
    album: PhotosAlbum,
    cache: PhotosSandboxCache,
    onItemClick: (mediaId: String, visibleOrderedIds: List<String>) -> Unit,
    modifier: Modifier = Modifier,
) {
    val albumItems = remember(snapshot, album) {
        PhotosAppController.resolveAlbumItems(snapshot, album)
    }
    if (albumItems.isEmpty()) {
        SuiteEmptyState(
            modifier = modifier
                .fillMaxSize()
                .testTag("photos_album_detail_empty"),
            icon = Icons.Rounded.FolderOpen,
            title = stringResource(R.string.photos_empty_album_detail_title),
            message = stringResource(R.string.photos_empty_album_detail_message),
        )
        return
    }

    val itemLookup = remember(albumItems) { albumItems.associateBy { it.id } }
    val orderedIds = remember(albumItems) { albumItems.map { it.id } }
    val sections = remember(albumItems) {
        buildMediaSections(
            items = albumItems,
            selectedIds = emptySet(),
            selectionMode = false,
        )
    }

    SuiteMediaGrid(
        modifier = modifier.testTag("photos_album_detail_grid"),
        sections = sections,
        contentPadding = PaddingValues(SuiteSpacing.xs),
        tileSpacing = 4.dp,
        onItemClick = { tile -> onItemClick(tile.id, orderedIds) },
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
