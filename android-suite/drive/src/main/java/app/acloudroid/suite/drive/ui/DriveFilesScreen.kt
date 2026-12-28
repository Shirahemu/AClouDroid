package app.acloudroid.suite.drive.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.FolderOff
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.OfflinePin
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.AssistChip
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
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
import app.acloudroid.suite.design.components.SuiteListCell
import app.acloudroid.suite.design.components.SuiteLoadingState
import app.acloudroid.suite.design.components.SuiteOfflineState
import app.acloudroid.suite.design.theme.SuiteSpacing
import app.acloudroid.suite.drive.R
import app.acloudroid.suite.drive.model.DriveBreadcrumb
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveFolderState
import app.acloudroid.suite.drive.model.DriveItem
import app.acloudroid.suite.drive.model.DriveItemKind
import app.acloudroid.suite.drive.model.DrivePreviewCapability
import app.acloudroid.suite.drive.model.DriveSortOrder
import app.acloudroid.suite.drive.model.DriveUiState
import app.acloudroid.suite.drive.model.DriveViewMode
import app.acloudroid.suite.drive.state.DriveAppController

@Composable
fun DriveFilesScreen(
    uiState: DriveUiState,
    onBreadcrumbClick: (Int) -> Unit,
    onSortOrderSelected: (DriveSortOrder) -> Unit,
    onSearchQueryChanged: (String) -> Unit,
    onClearSearch: () -> Unit,
    onItemClick: (DriveItem) -> Unit,
    onLoadMore: () -> Unit,
    onRefresh: () -> Unit,
    onCancelLoad: () -> Unit,
    onOpenAccount: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .testTag("drive_files_screen"),
    ) {
        if (uiState.folderState !is DriveFolderState.Disconnected) {
            BreadcrumbBar(
                breadcrumbs = uiState.breadcrumbs,
                onBreadcrumbClick = onBreadcrumbClick,
            )
            HorizontalDivider()
        }

        when (val folderState = uiState.folderState) {
            is DriveFolderState.Disconnected -> {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .testTag("drive_files_disconnected"),
                    contentAlignment = Alignment.Center,
                ) {
                    SuiteEmptyState(
                        icon = Icons.Rounded.FolderOff,
                        title = stringResource(R.string.drive_files_disconnected_title),
                        message = stringResource(R.string.drive_files_disconnected_message),
                        primaryAction = SuiteActionButton(
                            labelRes = R.string.drive_action_open_account,
                            onClick = onOpenAccount,
                        ),
                    )
                }
            }

            is DriveFolderState.Loading -> {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .testTag("drive_files_loading"),
                    contentAlignment = Alignment.Center,
                ) {
                    SuiteLoadingState(
                        title = stringResource(R.string.drive_files_loading_title),
                        message = stringResource(R.string.drive_files_loading_message),
                        progress = folderState.progress,
                        onCancel = onCancelLoad,
                        cancelLabelRes = R.string.drive_action_cancel,
                    )
                }
            }

            is DriveFolderState.Empty -> {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .testTag("drive_files_empty"),
                    contentAlignment = Alignment.Center,
                ) {
                    SuiteEmptyState(
                        icon = Icons.Rounded.FolderOpen,
                        title = stringResource(R.string.drive_files_empty_title),
                        message = stringResource(R.string.drive_files_empty_message),
                        primaryAction = SuiteActionButton(
                            labelRes = R.string.drive_action_refresh,
                            onClick = onRefresh,
                        ),
                    )
                }
            }

            is DriveFolderState.Error -> {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .testTag("drive_files_error"),
                    contentAlignment = Alignment.Center,
                ) {
                    SuiteErrorState(
                        title = stringResource(R.string.drive_files_error_title),
                        message = stringResource(folderState.errorCode.toStringRes()),
                        onRetry = onRefresh,
                        retryLabelRes = R.string.drive_action_retry,
                    )
                }
            }

            is DriveFolderState.Offline -> {
                if (folderState.cachedItems.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .testTag("drive_files_offline"),
                        contentAlignment = Alignment.Center,
                    ) {
                        SuiteOfflineState(
                            title = stringResource(R.string.drive_files_offline_title),
                            message = stringResource(R.string.drive_files_offline_message),
                            onRetry = onRefresh,
                            retryLabelRes = R.string.drive_action_retry,
                        )
                    }
                } else {
                    LoadedFolderContent(
                        rawItems = folderState.cachedItems,
                        sortOrder = uiState.sortOrder,
                        viewMode = uiState.viewMode,
                        loadedSearchQuery = uiState.loadedSearchQuery,
                        hasMore = false,
                        isLoadingMore = false,
                        loadMoreError = null,
                        onSortOrderSelected = onSortOrderSelected,
                        onSearchQueryChanged = onSearchQueryChanged,
                        onClearSearch = onClearSearch,
                        onItemClick = onItemClick,
                        onLoadMore = onLoadMore,
                    )
                }
            }

            is DriveFolderState.Ready -> {
                LoadedFolderContent(
                    rawItems = folderState.items,
                    sortOrder = uiState.sortOrder,
                    viewMode = uiState.viewMode,
                    loadedSearchQuery = uiState.loadedSearchQuery,
                    hasMore = folderState.nextCursor != null,
                    isLoadingMore = folderState.isLoadingMore,
                    loadMoreError = folderState.loadMoreError,
                    onSortOrderSelected = onSortOrderSelected,
                    onSearchQueryChanged = onSearchQueryChanged,
                    onClearSearch = onClearSearch,
                    onItemClick = onItemClick,
                    onLoadMore = onLoadMore,
                )
            }
        }
    }
}

@Composable
private fun BreadcrumbBar(
    breadcrumbs: List<DriveBreadcrumb>,
    onBreadcrumbClick: (Int) -> Unit,
) {
    val breadcrumbsDescription = stringResource(R.string.drive_breadcrumbs_cd)
    val rootTitle = stringResource(R.string.drive_root_folder_name)
    LazyRow(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("drive_breadcrumbs_bar")
            .semantics { contentDescription = breadcrumbsDescription },
        contentPadding = PaddingValues(horizontal = SuiteSpacing.md, vertical = SuiteSpacing.xs),
        horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        itemsIndexed(
            items = breadcrumbs,
            key = { index, crumb -> "${index}_${crumb.folderId.value}" },
        ) { index, crumb ->
            val label = crumb.title ?: rootTitle
            val openDescription = stringResource(R.string.drive_breadcrumb_open_cd, label)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
            ) {
                AssistChip(
                    onClick = { onBreadcrumbClick(index) },
                    label = {
                        Text(
                            text = label,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                    modifier = Modifier
                        .testTag("drive_breadcrumb_$index")
                        .semantics { contentDescription = openDescription },
                )
                if (index < breadcrumbs.lastIndex) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun LoadedFolderContent(
    rawItems: List<DriveItem>,
    sortOrder: DriveSortOrder,
    viewMode: DriveViewMode,
    loadedSearchQuery: String,
    hasMore: Boolean,
    isLoadingMore: Boolean,
    loadMoreError: DriveErrorCode?,
    onSortOrderSelected: (DriveSortOrder) -> Unit,
    onSearchQueryChanged: (String) -> Unit,
    onClearSearch: () -> Unit,
    onItemClick: (DriveItem) -> Unit,
    onLoadMore: () -> Unit,
) {
    val visible = remember(rawItems, sortOrder, loadedSearchQuery) {
        DriveAppController.visibleItems(
            items = rawItems,
            sortOrder = sortOrder,
            loadedSearchQuery = loadedSearchQuery,
        )
    }

    Column(modifier = Modifier.fillMaxSize()) {
        OutlinedTextField(
            value = loadedSearchQuery,
            onValueChange = onSearchQueryChanged,
            singleLine = true,
            label = { Text(text = stringResource(R.string.drive_search_loaded_label)) },
            placeholder = { Text(text = stringResource(R.string.drive_search_loaded_placeholder)) },
            leadingIcon = {
                Icon(imageVector = Icons.Rounded.Search, contentDescription = null)
            },
            trailingIcon = if (loadedSearchQuery.isNotEmpty()) {
                {
                    IconButton(
                        onClick = onClearSearch,
                        modifier = Modifier.testTag("drive_search_clear_button"),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = stringResource(R.string.drive_action_clear_search),
                        )
                    }
                }
            } else {
                null
            },
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = SuiteSpacing.md, vertical = SuiteSpacing.xs)
                .testTag("drive_search_loaded_input"),
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = SuiteSpacing.md),
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            DriveSortOrder.entries.forEach { order ->
                FilterChip(
                    selected = order == sortOrder,
                    onClick = { onSortOrderSelected(order) },
                    label = { Text(text = stringResource(order.toLabelRes())) },
                    modifier = Modifier.testTag("drive_sort_${order.name.lowercase()}"),
                )
            }
        }

        val countSummary = if (loadedSearchQuery.isBlank()) {
            pluralStringResource(
                id = R.plurals.drive_loaded_items_count,
                count = rawItems.size,
                rawItems.size,
            )
        } else {
            pluralStringResource(
                id = R.plurals.drive_filtered_items_count,
                count = visible.size,
                visible.size,
                rawItems.size,
            )
        }
        Text(
            text = countSummary,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier
                .padding(horizontal = SuiteSpacing.md, vertical = SuiteSpacing.xs)
                .testTag("drive_items_count_label"),
        )

        if (visible.isEmpty() && loadedSearchQuery.isNotBlank()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .testTag("drive_search_empty"),
                contentAlignment = Alignment.Center,
            ) {
                SuiteEmptyState(
                    icon = Icons.Rounded.Search,
                    title = stringResource(R.string.drive_search_no_matches_title),
                    message = stringResource(R.string.drive_search_no_matches_message),
                    primaryAction = SuiteActionButton(
                        labelRes = R.string.drive_action_clear_search,
                        onClick = onClearSearch,
                    ),
                )
            }
        } else if (viewMode == DriveViewMode.List) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .testTag("drive_files_list"),
                contentPadding = PaddingValues(bottom = SuiteSpacing.lg),
            ) {
                items(
                    items = visible,
                    key = { it.id.value },
                ) { item ->
                    DriveListItemRow(
                        item = item,
                        onClick = { onItemClick(item) },
                    )
                }
                if (hasMore || isLoadingMore || loadMoreError != null) {
                    item(key = "drive_pagination_footer") {
                        PaginationFooter(
                            hasMore = hasMore,
                            isLoadingMore = isLoadingMore,
                            loadMoreError = loadMoreError,
                            onLoadMore = onLoadMore,
                        )
                    }
                }
            }
        } else {
            LazyVerticalGrid(
                columns = GridCells.Adaptive(minSize = 156.dp),
                modifier = Modifier
                    .fillMaxSize()
                    .testTag("drive_files_grid"),
                contentPadding = PaddingValues(
                    start = SuiteSpacing.md,
                    top = SuiteSpacing.xs,
                    end = SuiteSpacing.md,
                    bottom = SuiteSpacing.lg,
                ),
                horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
                verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
            ) {
                items(
                    items = visible,
                    key = { it.id.value },
                ) { item ->
                    DriveGridItemCard(
                        item = item,
                        onClick = { onItemClick(item) },
                    )
                }
                if (hasMore || isLoadingMore || loadMoreError != null) {
                    item(
                        key = "drive_pagination_footer",
                        span = { GridItemSpan(maxLineSpan) },
                    ) {
                        PaginationFooter(
                            hasMore = hasMore,
                            isLoadingMore = isLoadingMore,
                            loadMoreError = loadMoreError,
                            onLoadMore = onLoadMore,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DriveListItemRow(
    item: DriveItem,
    onClick: () -> Unit,
) {
    val supporting = buildItemSupportingText(item)
    val itemDescription = if (item.kind == DriveItemKind.Folder) {
        stringResource(R.string.drive_item_folder_cd, item.displayName)
    } else {
        stringResource(R.string.drive_item_file_cd, item.displayName)
    }
    SuiteListCell(
        headline = item.displayName,
        supportingText = supporting,
        leadingIcon = itemLeadingIcon(item),
        trailingText = if (item.isCachedLocally) {
            stringResource(R.string.drive_item_cached_badge)
        } else {
            null
        },
        trailingIcon = when {
            item.kind == DriveItemKind.Folder -> Icons.AutoMirrored.Rounded.KeyboardArrowRight
            item.isCachedLocally -> Icons.Rounded.OfflinePin
            else -> null
        },
        onClick = onClick,
        modifier = Modifier
            .testTag("drive_item_${item.id.value}")
            .semantics { contentDescription = itemDescription },
    )
}

@Composable
private fun DriveGridItemCard(
    item: DriveItem,
    onClick: () -> Unit,
) {
    val itemDescription = if (item.kind == DriveItemKind.Folder) {
        stringResource(R.string.drive_item_folder_cd, item.displayName)
    } else {
        stringResource(R.string.drive_item_file_cd, item.displayName)
    }
    OutlinedCard(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(role = Role.Button, onClick = onClick)
            .testTag("drive_item_${item.id.value}")
            .semantics { contentDescription = itemDescription },
        shape = MaterialTheme.shapes.medium,
    ) {
        Column(
            modifier = Modifier.padding(SuiteSpacing.md),
            verticalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = itemLeadingIcon(item),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(28.dp),
                )
                if (item.isCachedLocally) {
                    Icon(
                        imageVector = Icons.Rounded.OfflinePin,
                        contentDescription = stringResource(R.string.drive_item_cached_badge),
                        tint = MaterialTheme.colorScheme.secondary,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
            Text(
                text = item.displayName,
                style = MaterialTheme.typography.titleSmall,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = buildItemSupportingText(item),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun PaginationFooter(
    hasMore: Boolean,
    isLoadingMore: Boolean,
    loadMoreError: DriveErrorCode?,
    onLoadMore: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(SuiteSpacing.md)
            .testTag("drive_pagination_footer"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
    ) {
        if (loadMoreError != null) {
            Surface(
                color = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(loadMoreError.toStringRes()),
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(SuiteSpacing.sm),
                )
            }
        }
        if (isLoadingMore) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
            ) {
                CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                Text(
                    text = stringResource(R.string.drive_loading_more_label),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        } else if (hasMore) {
            OutlinedButton(
                onClick = onLoadMore,
                modifier = Modifier
                    .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                    .testTag("drive_load_more_button"),
            ) {
                Text(text = stringResource(R.string.drive_load_more_action))
            }
        }
        Spacer(modifier = Modifier.height(SuiteSpacing.xs))
    }
}

@Composable
private fun buildItemSupportingText(item: DriveItem): String {
    val parts = buildList {
        add(stringResource(item.kind.toLabelRes()))
        item.sizeBytes?.let { add(formatByteSize(it)) }
        item.modifiedLabel?.let { add(it) }
    }
    return parts.joinToString(separator = " • ")
}

private fun itemLeadingIcon(item: DriveItem): ImageVector = when {
    item.kind == DriveItemKind.Folder -> Icons.Rounded.Folder
    item.previewCapability == DrivePreviewCapability.SafeImage -> Icons.Rounded.Image
    item.previewCapability == DrivePreviewCapability.SafePlainText -> Icons.Rounded.Description
    else -> Icons.AutoMirrored.Rounded.InsertDriveFile
}
