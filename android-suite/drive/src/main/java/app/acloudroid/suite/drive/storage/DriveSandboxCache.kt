package app.acloudroid.suite.drive.storage

import app.acloudroid.suite.drive.model.DriveCacheStats
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

/**
 * Bounded app-private cache strictly restricted to Stage 2 D2 `offlineDebug` synthetic fixtures.
 *
 * Scope & security boundary (explicit non-claims):
 * - Writes ([putReadOnly]) are permitted ONLY when [allowSyntheticWrites] is `true`
 *   (`offlineDebug` synthetic fixtures). `offlineRelease`, `liveDebug`, and `liveRelease` construct
 *   this cache with `allowSyntheticWrites = false`, so [putReadOnly] fails closed.
 * - Future live/production Drive downloads MUST NOT reuse this class; they must use the audited
 *   P1 `:secure-storage` + P2 JNI trusted opaque lease staging boundary (integrated in D4).
 * - This D2 shell cache enforces:
 *   - fail-closed `fsync` (`fd.sync()` failure aborts publication and deletes the temp file),
 *   - peak physical byte budgeting (existing committed files + temp files + incoming bytes checked
 *     with overflow-safe arithmetic before staging),
 *   - symlink rejection on root/target paths,
 *   - atomic same-directory `ATOMIC_MOVE` + `REPLACE_EXISTING` without non-atomic fallback,
 *   - opaque validated cache keys (display names are never used as paths) and bounded reads.
 * - It does NOT claim kernel-level `O_NOFOLLOW` TOCTOU immunity, cross-process lease authority,
 *   or on-disk media encryption.
 */
class DriveSandboxCache internal constructor(
    private val cacheRootDir: File,
    private val allowSyntheticWrites: Boolean = false,
    private val maxTotalBytes: Long = DEFAULT_MAX_TOTAL_BYTES,
    private val maxEntryBytes: Long = DEFAULT_MAX_ENTRY_BYTES,
    private val syncFd: (FileDescriptor) -> Unit = DEFAULT_SYNC_FD,
    private val atomicMove: (Path, Path) -> Unit = DEFAULT_ATOMIC_MOVE,
    private val deleteFile: (File) -> Boolean = DEFAULT_DELETE_FILE,
) {
    constructor(
        cacheRootDir: File,
        allowSyntheticWrites: Boolean = false,
        maxTotalBytes: Long = DEFAULT_MAX_TOTAL_BYTES,
        maxEntryBytes: Long = DEFAULT_MAX_ENTRY_BYTES,
    ) : this(
        cacheRootDir = cacheRootDir,
        allowSyntheticWrites = allowSyntheticWrites,
        maxTotalBytes = maxTotalBytes,
        maxEntryBytes = maxEntryBytes,
        syncFd = DEFAULT_SYNC_FD,
        atomicMove = DEFAULT_ATOMIC_MOVE,
        deleteFile = DEFAULT_DELETE_FILE,
    )

    init {
        require(maxTotalBytes > 0L) { "maxTotalBytes must be positive" }
        require(maxEntryBytes in 1L..maxTotalBytes) { "maxEntryBytes must be in 1..maxTotalBytes" }
    }

    @Synchronized
    fun putReadOnly(cacheKey: String, bytes: ByteArray) {
        check(allowSyntheticWrites) {
            "DriveSandboxCache writes are restricted to offlineDebug synthetic fixtures; " +
                "live/release builds must use P1/P2 trusted lease staging"
        }
        val incomingBytes = bytes.size.toLong()
        require(incomingBytes <= maxEntryBytes) {
            "Cache entry exceeds maximum allowed size"
        }
        ensureSafeRootDirectory()
        val target = resolveSafeFile(cacheKey)
        if (Files.isSymbolicLink(target.toPath())) {
            throw IOException("Refusing to write to symbolic link target")
        }

        // Peak physical accounting: while tempFile is staged alongside existing files (including
        // any prior version of target), total physical bytes on disk must stay <= maxTotalBytes.
        evictForPeakBudget(incomingBytes = incomingBytes)

        val tempFile = File(cacheRootDir.canonicalFile, "${TEMP_PREFIX}${cacheKey}_${System.nanoTime()}")
        if (Files.isSymbolicLink(tempFile.toPath())) {
            throw IOException("Refusing to stage into symbolic link")
        }
        var moved = false
        try {
            FileOutputStream(tempFile).use { fos ->
                fos.write(bytes)
                fos.flush()
                // Fail-closed: fsync failure aborts publication and cleans up tempFile.
                syncFd(fos.fd)
            }
            tempFile.setReadable(true, true)
            tempFile.setWritable(false, false)

            atomicMove(tempFile.toPath(), target.toPath())
            moved = true
        } finally {
            if (!moved && tempFile.exists()) {
                deleteFile(tempFile)
            }
        }
    }

    @Synchronized
    fun openReadOnlyBytes(cacheKey: String, maxBytes: Long = maxEntryBytes): ByteArray? {
        val effectiveCap = maxBytes.coerceIn(1L, maxEntryBytes)
        val file = getReadOnlyFile(cacheKey) ?: return null
        if (Files.isSymbolicLink(file.toPath())) return null
        val reportedLength = file.length()
        if (reportedLength < 0L || reportedLength > effectiveCap) {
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
                    if (totalRead > effectiveCap) {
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

    @Synchronized
    fun stats(): DriveCacheStats {
        if (!cacheRootDir.isDirectory || Files.isSymbolicLink(cacheRootDir.toPath())) {
            return DriveCacheStats()
        }
        val files = listCommittedCacheFiles()
        return DriveCacheStats(
            fileCount = files.size,
            totalBytes = files.sumOf { it.length() },
        )
    }

    @Synchronized
    internal fun orphanTempFileCount(): Int {
        if (!cacheRootDir.isDirectory || Files.isSymbolicLink(cacheRootDir.toPath())) return 0
        return listAllSandboxFiles().count { it.name.startsWith(TEMP_PREFIX) }
    }

    @Synchronized
    fun clearAll(): Boolean {
        if (!cacheRootDir.exists()) return true
        if (Files.isSymbolicLink(cacheRootDir.toPath())) return false
        var allDeleted = true
        listAllSandboxFiles().forEach { file ->
            if (!deleteFile(file)) {
                allDeleted = false
            }
        }
        return allDeleted && listAllSandboxFiles().isEmpty()
    }

    private fun getReadOnlyFile(cacheKey: String): File? {
        if (!cacheRootDir.isDirectory || Files.isSymbolicLink(cacheRootDir.toPath())) return null
        val candidate = runCatching { resolveSafeFile(cacheKey) }.getOrNull() ?: return null
        if (Files.isSymbolicLink(candidate.toPath())) return null
        return candidate.takeIf { it.isFile }
    }

    private fun ensureSafeRootDirectory() {
        if (cacheRootDir.exists() && Files.isSymbolicLink(cacheRootDir.toPath())) {
            throw IOException("Cache root directory must not be a symbolic link")
        }
        if (!cacheRootDir.exists() && !cacheRootDir.mkdirs()) {
            throw IOException("Unable to create sandbox cache directory")
        }
        if (!cacheRootDir.isDirectory || Files.isSymbolicLink(cacheRootDir.toPath())) {
            throw IOException("Cache root is not a regular directory")
        }
    }

    private fun listAllSandboxFiles(): List<File> {
        if (!cacheRootDir.isDirectory || Files.isSymbolicLink(cacheRootDir.toPath())) return emptyList()
        val rootCanonical = cacheRootDir.canonicalFile
        return cacheRootDir.listFiles()
            ?.filter { file ->
                !Files.isSymbolicLink(file.toPath()) &&
                    file.isFile &&
                    file.canonicalFile.parentFile == rootCanonical
            }
            .orEmpty()
    }

    private fun listCommittedCacheFiles(): List<File> {
        return listAllSandboxFiles().filterNot { it.name.startsWith(TEMP_PREFIX) }
    }

    private fun evictForPeakBudget(incomingBytes: Long) {
        val allFiles = listAllSandboxFiles()
        val orphanTempBytes = allFiles
            .filter { it.name.startsWith(TEMP_PREFIX) }
            .fold(0L) { acc, file -> Math.addExact(acc, file.length()) }

        val evictable = allFiles
            .filterNot { it.name.startsWith(TEMP_PREFIX) }
            .sortedBy { it.lastModified() }
            .toMutableList()

        var committedBytes = evictable.fold(0L) { acc, file -> Math.addExact(acc, file.length()) }
        while (Math.addExact(Math.addExact(committedBytes, orphanTempBytes), incomingBytes) > maxTotalBytes) {
            if (evictable.isEmpty()) {
                throw IOException("Insufficient peak sandbox cache budget")
            }
            val oldest = evictable.removeAt(0)
            val oldestSize = oldest.length()
            if (!deleteFile(oldest)) {
                throw IOException("Failed to evict sandbox cache entry")
            }
            committedBytes -= oldestSize
        }
    }

    private fun resolveSafeFile(cacheKey: String): File {
        require(isValidCacheKey(cacheKey)) { "Invalid cache key" }
        val rootCanonical = cacheRootDir.canonicalFile
        val rawCandidate = File(rootCanonical, cacheKey)
        if (Files.isSymbolicLink(rawCandidate.toPath())) {
            throw IOException("Cache entry must not be a symbolic link")
        }
        val candidate = rawCandidate.canonicalFile
        require(candidate.parentFile == rootCanonical) { "Cache key escapes sandbox root" }
        return candidate
    }

    companion object {
        const val CACHE_SUBDIR_NAME: String = "drive-readonly-cache"
        const val DEFAULT_MAX_TOTAL_BYTES: Long = 24L * 1024L * 1024L
        const val DEFAULT_MAX_ENTRY_BYTES: Long = 4L * 1024L * 1024L
        const val MAX_TEXT_PREVIEW_BYTES: Long = 64L * 1024L
        const val MAX_IMAGE_PREVIEW_BYTES: Long = 4L * 1024L * 1024L
        internal const val TEMP_PREFIX: String = ".tmp_"

        private val SAFE_KEY_REGEX = Regex("^[A-Za-z0-9._-]{1,120}$")

        private val DEFAULT_SYNC_FD: (FileDescriptor) -> Unit = { fd ->
            fd.sync()
        }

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
    }
}
