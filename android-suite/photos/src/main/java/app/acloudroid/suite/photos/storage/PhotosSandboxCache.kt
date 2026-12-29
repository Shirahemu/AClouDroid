package app.acloudroid.suite.photos.storage

import app.acloudroid.suite.photos.model.PhotosCacheStats
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

/**
 * Private, read-only sandbox cache for media thumbnails and local previews.
 *
 * Security & durability invariants:
 * - Strictly confined to [cacheRootDir] (canonical path check prevents directory traversal).
 * - Rejects cache keys with path separators, parent references, or control characters.
 * - Enforces single-entry and total byte budgets; aborts with [IOException] if eviction fails or
 *   remaining space is insufficient (never silently exceeds [maxTotalBytes]).
 * - Stages to a same-directory `.tmp_` file, marks it read-only, and publishes via atomic
 *   same-directory replace (`ATOMIC_MOVE` + `REPLACE_EXISTING`) without pre-deleting the target
 *   or falling back to non-atomic copy.
 * - [clearAll] removes both committed cache entries and orphan `.tmp_` staging files and reports
 *   `false` if any file remains.
 * - [openReadOnlyBytes] bounds reads to [maxEntryBytes].
 *
 * Note: First APK is strictly read-only with zero SAF/export. Future live backend integration
 * will introduce generation-isolated cache directories; this shell stores bounded local
 * fixtures/thumbnails only.
 */
class PhotosSandboxCache internal constructor(
    private val cacheRootDir: File,
    private val maxTotalBytes: Long = DEFAULT_MAX_TOTAL_BYTES,
    private val maxEntryBytes: Long = DEFAULT_MAX_ENTRY_BYTES,
    private val atomicMove: (Path, Path) -> Unit = DEFAULT_ATOMIC_MOVE,
    private val deleteFile: (File) -> Boolean = DEFAULT_DELETE_FILE,
) {
    constructor(
        cacheRootDir: File,
        maxTotalBytes: Long = DEFAULT_MAX_TOTAL_BYTES,
        maxEntryBytes: Long = DEFAULT_MAX_ENTRY_BYTES,
    ) : this(
        cacheRootDir = cacheRootDir,
        maxTotalBytes = maxTotalBytes,
        maxEntryBytes = maxEntryBytes,
        atomicMove = DEFAULT_ATOMIC_MOVE,
        deleteFile = DEFAULT_DELETE_FILE,
    )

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

        // Strictly enforce total budget before publishing; abort if eviction fails.
        evictIfNeeded(incomingBytes = bytes.size.toLong(), excluding = target)

        val tempFile = File(cacheRootDir.canonicalFile, "${TEMP_PREFIX}${cacheKey}_${System.nanoTime()}")
        var moved = false
        try {
            FileOutputStream(tempFile).use { fos ->
                fos.write(bytes)
                fos.flush()
                runCatching { fos.fd.sync() }
            }
            tempFile.setReadable(true, true)
            tempFile.setWritable(false, false)

            // True atomic same-directory replace: never pre-delete target or fall back to copyTo.
            atomicMove(tempFile.toPath(), target.toPath())
            moved = true
            return target
        } finally {
            if (!moved && tempFile.exists()) {
                deleteFile(tempFile)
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
        val reportedLength = file.length()
        if (reportedLength < 0L || reportedLength > maxEntryBytes) {
            return null
        }
        return runCatching {
            val out = ByteArrayOutputStream(reportedLength.toInt().coerceAtMost(64 * 1024))
            val buffer = ByteArray(8 * 1024)
            var totalRead = 0L
            FileInputStream(file).use { input ->
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    totalRead += read
                    if (totalRead > maxEntryBytes) {
                        return null
                    }
                    out.write(buffer, 0, read)
                }
            }
            out.toByteArray()
        }.getOrNull()
    }

    @Synchronized
    fun contains(cacheKey: String): Boolean = getReadOnlyFile(cacheKey) != null

    /**
     * Validates that a cached entry is confined within [cacheRootDir], marked read-only,
     * non-empty and within [maxEntryBytes], and starts with a recognized image container signature
     * (PNG, JPEG, GIF, or WebP) so corrupted or truncated error payloads fail closed.
     */
    @Synchronized
    fun validateCachedImage(cacheKey: String): Boolean {
        val file = getReadOnlyFile(cacheKey) ?: return false
        if (file.canWrite()) return false
        val len = file.length()
        if (len < 12L || len > maxEntryBytes) return false
        val header = ByteArray(12)
        val read = runCatching {
            FileInputStream(file).use { it.read(header) }
        }.getOrDefault(-1)
        if (read < 12) return false
        return hasValidImageMagic(header)
    }

    @Synchronized
    fun stats(): PhotosCacheStats {
        if (!cacheRootDir.isDirectory) return PhotosCacheStats()
        val files = listCommittedCacheFiles()
        return PhotosCacheStats(
            fileCount = files.size,
            totalBytes = files.sumOf { it.length() },
        )
    }

    @Synchronized
    internal fun orphanTempFileCount(): Int {
        if (!cacheRootDir.isDirectory) return 0
        return listAllSandboxFiles().count { it.name.startsWith(TEMP_PREFIX) }
    }

    @Synchronized
    fun clearAll(): Boolean {
        if (!cacheRootDir.exists()) return true
        var allDeleted = true
        listAllSandboxFiles().forEach { file ->
            if (!deleteFile(file)) {
                allDeleted = false
            }
        }
        return allDeleted && listAllSandboxFiles().isEmpty()
    }

    private fun ensureRootDirectory() {
        if (!cacheRootDir.exists() && !cacheRootDir.mkdirs()) {
            throw IOException("Unable to create sandbox cache directory")
        }
    }

    private fun listAllSandboxFiles(): List<File> {
        if (!cacheRootDir.isDirectory) return emptyList()
        val rootCanonical = cacheRootDir.canonicalFile
        return cacheRootDir.listFiles()
            ?.filter { file ->
                file.isFile && file.canonicalFile.parentFile == rootCanonical
            }
            .orEmpty()
    }

    private fun listCommittedCacheFiles(): List<File> {
        return listAllSandboxFiles().filterNot { it.name.startsWith(TEMP_PREFIX) }
    }

    private fun evictIfNeeded(incomingBytes: Long, excluding: File) {
        val existing = listCommittedCacheFiles()
            .filterNot { it.name == excluding.name }
            .sortedBy { it.lastModified() }
            .toMutableList()
        var currentTotal = existing.sumOf { it.length() }
        while (currentTotal + incomingBytes > maxTotalBytes) {
            if (existing.isEmpty()) {
                throw IOException("Insufficient sandbox cache budget")
            }
            val oldest = existing.removeAt(0)
            val oldestSize = oldest.length()
            if (!deleteFile(oldest)) {
                throw IOException("Failed to evict sandbox cache entry")
            }
            currentTotal -= oldestSize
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
        internal const val TEMP_PREFIX: String = ".tmp_"

        private val SAFE_KEY_REGEX = Regex("^[A-Za-z0-9._-]{1,120}$")

        private val DEFAULT_ATOMIC_MOVE: (Path, Path) -> Unit = { source, target ->
            Files.move(
                source,
                target,
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        }

        private val DEFAULT_DELETE_FILE: (File) -> Boolean = { file ->
            file.setWritable(true, true)
            file.delete()
        }

        fun isValidCacheKey(cacheKey: String): Boolean {
            if (cacheKey.isBlank()) return false
            if (cacheKey.contains("..")) return false
            if (cacheKey.startsWith(".")) return false
            return SAFE_KEY_REGEX.matches(cacheKey)
        }

        internal fun hasValidImageMagic(header: ByteArray): Boolean {
            if (header.size < 12) return false
            val isPng = header[0] == 0x89.toByte() &&
                header[1] == 0x50.toByte() &&
                header[2] == 0x4E.toByte() &&
                header[3] == 0x47.toByte()
            val isJpeg = header[0] == 0xFF.toByte() &&
                header[1] == 0xD8.toByte() &&
                header[2] == 0xFF.toByte()
            val isGif = header[0] == 0x47.toByte() &&
                header[1] == 0x49.toByte() &&
                header[2] == 0x46.toByte() &&
                header[3] == 0x38.toByte()
            val isWebp = header[0] == 0x52.toByte() &&
                header[1] == 0x49.toByte() &&
                header[2] == 0x46.toByte() &&
                header[3] == 0x46.toByte() &&
                header[8] == 0x57.toByte() &&
                header[9] == 0x45.toByte() &&
                header[10] == 0x42.toByte() &&
                header[11] == 0x50.toByte()
            return isPng || isJpeg || isGif || isWebp
        }
    }
}
