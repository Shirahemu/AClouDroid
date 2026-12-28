package app.acloudroid.suite.photos.storage

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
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
 * Exports a local read-only sandbox cached item to a user-selected Android Storage Access
 * Framework document URI (`ActivityResultContracts.CreateDocument`).
 *
 * Scope & partial-output semantics:
 * - Exports bounded, already-cached local sandbox bytes only; this shell does NOT perform live
 *   remote media streaming (future live wiring will use generation-isolated cache + streaming).
 * - Requires zero broad storage or media permissions.
 * - Because SAF `CreateDocument` creates the target document before writing begins, cancelling
 *   or failing mid-write may leave an empty or partial file at [targetUri] if the document
 *   provider does not support [DocumentsContract.deleteDocument]. Best-effort cleanup is
 *   attempted on failure or cancellation, and the UI surfaces this limitation explicitly.
 */
object PhotosSafExporter {
    suspend fun exportCachedItem(
        contentResolver: ContentResolver,
        cache: PhotosSandboxCache,
        cacheKey: String,
        targetUri: Uri,
    ): PhotosExportOutcome = withContext(Dispatchers.IO) {
        var openedOutput = false
        try {
            ensureActive()
            val payload = cache.openReadOnlyBytes(cacheKey)
                ?: return@withContext PhotosExportOutcome.NotCached
            ensureActive()
            val outputStream = contentResolver.openOutputStream(targetUri, "wt")
                ?: return@withContext PhotosExportOutcome.Failed
            openedOutput = true
            outputStream.use { stream ->
                var offset = 0
                val chunkSize = 16 * 1024
                while (offset < payload.size) {
                    ensureActive()
                    val length = minOf(chunkSize, payload.size - offset)
                    stream.write(payload, offset, length)
                    offset += length
                }
                ensureActive()
                stream.flush()
            }
            PhotosExportOutcome.Success
        } catch (cancelled: CancellationException) {
            if (openedOutput) {
                runCatching { DocumentsContract.deleteDocument(contentResolver, targetUri) }
            }
            throw cancelled
        } catch (_: Throwable) {
            if (openedOutput) {
                runCatching { DocumentsContract.deleteDocument(contentResolver, targetUri) }
            }
            PhotosExportOutcome.Failed
        }
    }
}
