package app.acloudroid.suite.design.components

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyGridState
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.OfflinePin
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.R
import app.acloudroid.suite.design.theme.SuiteSpacing

/**
 * Immutable UI state for a single tile in [SuiteMediaGrid].
 *
 * Host apps supply their own thumbnail renderer via the `mediaContent` slot so the design
 * library remains free of image-loading or network dependencies.
 */
@Immutable
data class SuiteMediaTileState(
    val id: String,
    val contentDescription: String,
    val aspectRatio: Float = 1f,
    val durationLabel: String? = null,
    val isSelected: Boolean = false,
    val selectionMode: Boolean = false,
    val isOfflineAvailable: Boolean = false,
    val isVideo: Boolean = false,
)

/**
 * Grouped media section (for example, by date or album) rendered with a full-width heading.
 */
@Immutable
data class SuiteMediaGridSection(
    val id: String,
    val headerTitle: String,
    val items: List<SuiteMediaTileState>,
)

/**
 * Photos-style responsive media grid primitive.
 *
 * Adapts column count from available width using [SuiteLayoutPolicy.resolveMediaGridColumns],
 * renders accessible full-width section headings, supports selection semantics without relying
 * on color alone, and delegates thumbnail rendering to [mediaContent].
 */
@Composable
fun SuiteMediaGrid(
    sections: List<SuiteMediaGridSection>,
    mediaContent: @Composable BoxScope.(SuiteMediaTileState) -> Unit,
    modifier: Modifier = Modifier,
    gridState: LazyGridState = rememberLazyGridState(),
    minCellSizeDp: Int = SuiteLayoutPolicy.DEFAULT_MEDIA_MIN_CELL_DP,
    minColumns: Int = SuiteLayoutPolicy.DEFAULT_MEDIA_MIN_COLUMNS,
    maxColumns: Int = SuiteLayoutPolicy.DEFAULT_MEDIA_MAX_COLUMNS,
    tileSpacing: Dp = 4.dp,
    contentPadding: PaddingValues = PaddingValues(SuiteSpacing.xs),
    onItemClick: ((SuiteMediaTileState) -> Unit)? = null,
    onItemLongClick: ((SuiteMediaTileState) -> Unit)? = null,
) {
    val gridDescription = stringResource(R.string.suite_design_media_grid_description)

    BoxWithConstraints(modifier = modifier.fillMaxSize()) {
        val columnCount = SuiteLayoutPolicy.resolveMediaGridColumns(
            widthDp = maxWidth.value.toInt(),
            minCellSizeDp = minCellSizeDp,
            minColumns = minColumns,
            maxColumns = maxColumns,
        )

        LazyVerticalGrid(
            columns = GridCells.Fixed(columnCount),
            state = gridState,
            contentPadding = contentPadding,
            horizontalArrangement = Arrangement.spacedBy(tileSpacing),
            verticalArrangement = Arrangement.spacedBy(tileSpacing),
            modifier = Modifier
                .fillMaxSize()
                .testTag("suite_media_grid")
                .semantics { contentDescription = gridDescription },
        ) {
            sections.forEach { section ->
                if (section.headerTitle.isNotBlank()) {
                    item(
                        key = "header_${section.id}",
                        span = { GridItemSpan(maxLineSpan) },
                        contentType = "section_header",
                    ) {
                        Text(
                            text = section.headerTitle,
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(
                                    start = SuiteSpacing.xs,
                                    end = SuiteSpacing.xs,
                                    top = SuiteSpacing.sm,
                                    bottom = SuiteSpacing.xs,
                                )
                                .semantics { heading() },
                        )
                    }
                }

                items(
                    items = section.items,
                    key = { it.id },
                    contentType = { "media_tile" },
                ) { tile ->
                    SuiteMediaTile(
                        state = tile,
                        onClick = onItemClick?.let { handler -> { handler(tile) } },
                        onLongClick = onItemLongClick?.let { handler -> { handler(tile) } },
                        mediaContent = mediaContent,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun SuiteMediaTile(
    state: SuiteMediaTileState,
    mediaContent: @Composable BoxScope.(SuiteMediaTileState) -> Unit,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    onLongClick: (() -> Unit)? = null,
) {
    val tileShape = MaterialTheme.shapes.small
    val selectionLabel = when {
        state.isSelected -> stringResource(R.string.suite_design_media_tile_selected)
        state.selectionMode -> stringResource(R.string.suite_design_media_tile_not_selected)
        else -> null
    }
    val videoLabel = if (state.isVideo && !state.durationLabel.isNullOrBlank()) {
        stringResource(R.string.suite_design_media_tile_video_duration, state.durationLabel)
    } else {
        null
    }
    val offlineLabel = if (state.isOfflineAvailable) {
        stringResource(R.string.suite_design_media_tile_offline_available)
    } else {
        null
    }
    val combinedDescription = listOfNotNull(
        state.contentDescription,
        videoLabel,
        offlineLabel,
        selectionLabel,
    ).joinToString(separator = ", ")

    val interactiveModifier = if (onClick != null || onLongClick != null) {
        Modifier.combinedClickable(
            onClick = { onClick?.invoke() },
            onLongClick = onLongClick,
        )
    } else {
        Modifier
    }

    val borderModifier = if (state.isSelected) {
        Modifier.border(
            width = 3.dp,
            color = MaterialTheme.colorScheme.primary,
            shape = tileShape,
        )
    } else {
        Modifier
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .aspectRatio(state.aspectRatio.coerceAtLeast(0.25f))
            .clip(tileShape)
            .background(MaterialTheme.colorScheme.surfaceContainerHigh)
            .then(borderModifier)
            .then(interactiveModifier)
            .testTag("suite_media_tile_${state.id}")
            .semantics(mergeDescendants = true) {
                contentDescription = combinedDescription
                if (state.selectionMode || state.isSelected) {
                    selected = state.isSelected
                }
            },
    ) {
        mediaContent(state)

        if (state.selectionMode || state.isSelected) {
            Surface(
                modifier = Modifier
                    .align(Alignment.TopStart)
                    .padding(SuiteSpacing.xxs),
                shape = CircleShape,
                color = if (state.isSelected) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.surface.copy(alpha = 0.85f)
                },
                contentColor = if (state.isSelected) {
                    MaterialTheme.colorScheme.onPrimary
                } else {
                    MaterialTheme.colorScheme.onSurface
                },
            ) {
                Icon(
                    imageVector = if (state.isSelected) {
                        Icons.Rounded.CheckCircle
                    } else {
                        Icons.Rounded.RadioButtonUnchecked
                    },
                    contentDescription = null,
                    modifier = Modifier
                        .padding(2.dp)
                        .size(18.dp),
                )
            }
        }

        if (state.isOfflineAvailable) {
            Surface(
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .padding(SuiteSpacing.xxs),
                shape = CircleShape,
                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                contentColor = MaterialTheme.colorScheme.onSurface,
            ) {
                Icon(
                    imageVector = Icons.Rounded.OfflinePin,
                    contentDescription = null,
                    modifier = Modifier
                        .padding(2.dp)
                        .size(16.dp),
                )
            }
        }

        if (state.isVideo && !state.durationLabel.isNullOrBlank()) {
            Surface(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(SuiteSpacing.xxs),
                shape = MaterialTheme.shapes.extraSmall,
                color = MaterialTheme.colorScheme.inverseSurface.copy(alpha = 0.88f),
                contentColor = MaterialTheme.colorScheme.inverseOnSurface,
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(14.dp),
                    )
                    Text(
                        text = state.durationLabel,
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
            }
        }
    }
}
