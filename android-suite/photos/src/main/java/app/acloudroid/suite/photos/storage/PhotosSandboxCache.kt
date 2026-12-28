package app.acloudroid.suite.photos.storage

import app.acloudroid.suite.photos.model.PhotosCacheStats
import java.io.File
import java.io.IOException

/**
 * Private, read-only sandbox cache for media thumbnails and local previews.
 *
 * Security invariants:
 * - Strictly confined to [cacheRootDir] (canonical path check prevents directory traversal).
 * - Rejects cache keys with path separators, parent references, or control characters.
 * - Enforces single-entry and total byte budgets.
 * - Marks committed cache files read-only (`setWritable(false, false)`) after atomic rename.
 */
class PhotosSandboxCache(
    private val cacheRootDir: File,
    private val maxTotalBytes: Long = DEFAULT_MAX_TOTAL_BYTES,
    private val maxEntryBytes: Long = DEFAULT_MAX_ENTRY_BYTES,
) {
    init {
        require(maxTotalBytes > 0L) { "maxTotalBytes must be positive" }
        require(maxEntryBytes in 1L..maxTotalBytes) { "maxEntryBytes must be in 1..maxTotalBytes" }
    }

    @Synchronized
    fun putReadOnly(cacheKey: String, bytes: ByteArray): File {
        require(bytes.size.toLong() <= maxEntryBytes) {
            "Cache entry exceeds maximum allowed size"
        }
        ensureRootDirectory()
        val target = resolveSafeFile(cacheKey)

        // Evict oldest files if adding this entry would exceed the total budget.
        evictIfNeeded(incomingBytes = bytes.size.toLong(), excluding = target)

        val tempFile = File(cacheRootDir, ".tmp_${cacheKey}_${System.nanoTime()}")
        try {
            tempFile.writeBytes(bytes)
            if (target.exists()) {
                target.setWritable(true, true)
                if (!target.delete()) {
                    throw IOException("Could not replace existing cache entry")
                }
            }
            if (!tempFile.renameTo(target)) {
                tempFile.copyTo(target, overwrite = true)
                tempFile.delete()
            }
            target.setReadable(true, true)
            target.setWritable(false, false)
            return target
        } finally {
            if (tempFile.exists()) {
                tempFile.delete()
            }
        }
    }

    @Synchronized
    fun getReadOnlyFile(cacheKey: String): File? {
        if (!cacheRootDir.isDirectory) return null
        val candidate = runCatching { resolveSafeFile(cacheKey) }.getOrNull() ?: return null
        return candidate.takeIf { it.isFile }
    }

    @Synchronized
    fun openReadOnlyBytes(cacheKey: String): ByteArray? {
        val file = getReadOnlyFile(cacheKey) ?: return null
        return runCatching { file.readBytes() }.getOrNull()
    }

    @Synchronized
    fun contains(cacheKey: String): Boolean = getReadOnlyFile(cacheKey) != null

    @Synchronized
    fun stats(): PhotosCacheStats {
        if (!cacheRootDir.isDirectory) return PhotosCacheStats()
        val files = listCacheFiles()
        return PhotosCacheStats(
            fileCount = files.size,
            totalBytes = files.sumOf { it.length() },
        )
    }

    @Synchronized
    fun clearAll(): Boolean {
        if (!cacheRootDir.exists()) return true
        var allDeleted = true
        listCacheFiles().forEach { file ->
            file.setWritable(true, true)
            if (!file.delete()) {
                allDeleted = false
            }
        }
        return allDeleted
    }

    private fun ensureRootDirectory() {
        if (!cacheRootDir.exists() && !cacheRootDir.mkdirs()) {
            throw IOException("Unable to create sandbox cache directory")
        }
    }

    private fun listCacheFiles(): List<File> {
        val rootCanonical = cacheRootDir.canonicalFile
        return cacheRootDir.listFiles()
            ?.filter { file ->
                file.isFile &&
                    !file.name.startsWith(".tmp_") &&
                    file.canonicalFile.parentFile == rootCanonical
            }
            .orEmpty()
    }

    private fun evictIfNeeded(incomingBytes: Long, excluding: File) {
        val existing = listCacheFiles()
            .filterNot { it.name == excluding.name }
            .sortedBy { it.lastModified() }
            .toMutableList()
        var currentTotal = existing.sumOf { it.length() }
        while (currentTotal + incomingBytes > maxTotalBytes && existing.isNotEmpty()) {
            val oldest = existing.removeAt(0)
            val oldestSize = oldest.length()
            oldest.setWritable(true, true)
            if (oldest.delete()) {
                currentTotal -= oldestSize
            }
        }
    }

    private fun resolveSafeFile(cacheKey: String): File {
        require(isValidCacheKey(cacheKey)) { "Invalid cache key" }
        val rootCanonical = cacheRootDir.canonicalFile
        val candidate = File(rootCanonical, cacheKey).canonicalFile
        require(candidate.parentFile == rootCanonical) { "Cache key escapes sandbox root" }
        return candidate
    }

    companion object {
        const val CACHE_SUBDIR_NAME: String = "photos-readonly-cache"
        const val DEFAULT_MAX_TOTAL_BYTES: Long = 32L * 1024L * 1024L
        const val DEFAULT_MAX_ENTRY_BYTES: Long = 8L * 1024L * 1024L

        private val SAFE_KEY_REGEX = Regex("^[A-Za-z0-9._-]{1,120}$")
        private val UNSAFE_EXPORT_CHARS = Regex("[^A-Za-z0-9._ -]")
        private val REPEATED_DOTS = Regex("\\.{2,}")

        fun isValidCacheKey(cacheKey: String): Boolean {
            if (cacheKey.isBlank()) return false
            if (cacheKey.contains("..")) return false
            if (cacheKey.startsWith(".")) return false
            return SAFE_KEY_REGEX.matches(cacheKey)
        }

        /**
         * Produces a safe filename suggestion for Android Storage Access Framework
         * (`ActivityResultContracts.CreateDocument`), removing path separators and control characters.
         */
        fun sanitizeExportFilename(rawName: String, fallbackExtension: String = "png"): String {
            val safeExt = fallbackExtension.filter { it.isLetterOrDigit() }.ifEmpty { "bin" }
            val normalized = rawName
                .replace('/', '_')
                .replace('\\', '_')
                .replace(REPEATED_DOTS, "_")
                .replace(UNSAFE_EXPORT_CHARS, "_")
                .trim()
                .trim('.')
                .trim()

            if (!normalized.any { it.isLetterOrDigit() }) {
                return "photo_export.$safeExt"
            }

            val bounded = normalized.take(80).trimEnd('.', ' ')
            if (!bounded.any { it.isLetterOrDigit() }) {
                return "photo_export.$safeExt"
            }

            val lastDot = bounded.lastIndexOf('.')
            val hasValidExtension = lastDot > 0 &&
                lastDot < bounded.lastIndex &&
                bounded.substring(lastDot + 1).all { it.isLetterOrDigit() }

            return if (hasValidExtension) {
                bounded
            } else {
                "${bounded.trimEnd('.')}.$safeExt"
            }
        }
    }
}
