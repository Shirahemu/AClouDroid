package app.acloudroid.suite.photos.storage

import android.content.ContentResolver
import android.net.Uri
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

sealed interface PhotosExportOutcome {
    data object Success : PhotosExportOutcome
    data object Cancelled : PhotosExportOutcome
    data object NotCached : PhotosExportOutcome
    data object Failed : PhotosExportOutcome
}

/**
 * Exports a read-only sandbox cached item to a user-selected Android Storage Access Framework
 * document URI. Requires zero broad storage or media permissions.
 */
object PhotosSafExporter {
    suspend fun exportCachedItem(
        contentResolver: ContentResolver,
        cache: PhotosSandboxCache,
        cacheKey: String,
        targetUri: Uri,
    ): PhotosExportOutcome = withContext(Dispatchers.IO) {
        try {
            ensureActive()
            val payload = cache.openReadOnlyBytes(cacheKey) ?: return@withContext PhotosExportOutcome.NotCached
            ensureActive()
            val outputStream = contentResolver.openOutputStream(targetUri)
                ?: return@withContext PhotosExportOutcome.Failed
            outputStream.use { stream ->
                ensureActive()
                stream.write(payload)
                stream.flush()
            }
            PhotosExportOutcome.Success
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Throwable) {
            PhotosExportOutcome.Failed
        }
    }
}
