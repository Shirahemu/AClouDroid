package app.acloudroid.suite.photos.ui

import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudQueue
import androidx.compose.material.icons.rounded.Photo
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.theme.SuiteSpacing
import app.acloudroid.suite.photos.R
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosMediaType
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Renders media strictly from the local read-only [PhotosSandboxCache].
 * Never performs network requests or delegates to third-party image loaders.
 */
@Composable
fun SandboxMediaPreview(
    item: PhotosMediaItem,
    cache: PhotosSandboxCache,
    modifier: Modifier = Modifier,
    contentScale: ContentScale = ContentScale.Crop,
    showUncachedLabel: Boolean = false,
) {
    val bitmapState = produceState<ImageBitmap?>(
        initialValue = null,
        key1 = item.cacheKey,
        key2 = item.isCachedLocally,
    ) {
        value = if (item.isCachedLocally) {
            withContext(Dispatchers.IO) {
                val bytes = cache.openReadOnlyBytes(item.cacheKey) ?: return@withContext null
                runCatching {
                    BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
                }.getOrNull()
            }
        } else {
            null
        }
    }

    val bitmap = bitmapState.value
    if (bitmap != null) {
        Image(
            bitmap = bitmap,
            contentDescription = null,
            contentScale = contentScale,
            modifier = modifier.fillMaxSize(),
        )
    } else {
        val gradientColors = placeholderGradient(
            seed = item.accentSeed,
            primary = MaterialTheme.colorScheme.primaryContainer,
            secondary = MaterialTheme.colorScheme.secondaryContainer,
            tertiary = MaterialTheme.colorScheme.tertiaryContainer,
        )
        Box(
            modifier = modifier
                .fillMaxSize()
                .background(Brush.linearGradient(gradientColors)),
            contentAlignment = Alignment.Center,
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(SuiteSpacing.xxs),
                modifier = Modifier.padding(SuiteSpacing.xs),
            ) {
                Icon(
                    imageVector = when {
                        !item.isCachedLocally -> Icons.Rounded.CloudQueue
                        item.mediaType == PhotosMediaType.Video -> Icons.Rounded.Videocam
                        else -> Icons.Rounded.Photo
                    },
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSecondaryContainer,
                    modifier = Modifier.size(28.dp),
                )
                if (showUncachedLabel) {
                    Text(
                        text = stringResource(
                            if (item.isCachedLocally) {
                                R.string.photos_tile_cached_label
                            } else {
                                R.string.photos_tile_remote_placeholder_label
                            },
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

internal fun placeholderGradient(
    seed: Int,
    primary: Color,
    secondary: Color,
    tertiary: Color,
): List<Color> = when (Math.floorMod(seed, 3)) {
    0 -> listOf(primary, secondary)
    1 -> listOf(secondary, tertiary)
    else -> listOf(tertiary, primary)
}
