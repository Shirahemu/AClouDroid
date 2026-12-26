package app.acloudroid.qwq.feature.photos.ui.map

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap

enum class MapBaseStyle(
    val usesGcj02: Boolean,
    val minNativeZoom: Int,
    val maxNativeZoom: Int
) {
    /** Light offline coordinate grid. */
    STANDARD(usesGcj02 = false, minNativeZoom = 3, maxNativeZoom = 18),
    /** Legacy view compatibility; no satellite imagery is loaded. */
    SATELLITE(usesGcj02 = false, minNativeZoom = 2, maxNativeZoom = 18),
    /** Dark offline coordinate grid. */
    DARK(usesGcj02 = false, minNativeZoom = 3, maxNativeZoom = 18)
}

internal enum class TileLayer {
    BASE,
    LABEL_OVERLAY
}

internal data class TileKey(
    val style: MapBaseStyle,
    val layer: TileLayer,
    val z: Int,
    val x: Int,
    val y: Int
)

/** Offline coordinate grid: no network client, tile requests, or persistent location cache. */
@Suppress("UNUSED_PARAMETER")
internal class PhotoMapTileLoader(
    context: Context,
    onTileLoaded: () -> Unit
) {
    private val grid = Bitmap.createBitmap(256, 256, Bitmap.Config.ARGB_8888).apply {
        eraseColor(Color.rgb(233, 238, 242))
        val paint = Paint().apply {
            color = Color.rgb(190, 202, 212)
            strokeWidth = 1f
        }
        val canvas = Canvas(this)
        for (i in 0 until 256 step 64) {
            canvas.drawLine(i.toFloat(), 0f, i.toFloat(), 256f, paint)
            canvas.drawLine(0f, i.toFloat(), 256f, i.toFloat(), paint)
        }
    }.asImageBitmap()

    fun getOrRequest(key: TileKey): ImageBitmap? =
        if (key.layer == TileLayer.BASE) grid else null

    fun findCachedAncestor(key: TileKey): Pair<TileKey, ImageBitmap>? = null

    fun close() = Unit
}
