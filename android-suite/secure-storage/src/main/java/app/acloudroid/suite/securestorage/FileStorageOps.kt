package app.acloudroid.suite.securestorage

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes

internal enum class FilePresence {
    ABSENT,
    REGULAR_FILE,
    NON_REGULAR_ENTRY,
}

internal enum class DirPresence {
    ABSENT,
    DIRECTORY,
    NON_DIRECTORY,
}

/**
 * Thrown when `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)` already replaced the target
 * directory entry, or failed ambiguously, or the subsequent parent directory `fsync` failed.
 *
 * Callers MUST treat the on-disk state as an uncertain commit and enter fail-closed quarantine.
 */
internal class PostRenameSyncException : IOException("Directory fsync failed after atomic rename")

internal interface FileStorageOps {
    @Throws(IOException::class)
    fun ensureDirectory(dir: File)

    @Throws(IOException::class)
    fun <T> withProcessLock(lockFile: File, block: () -> T): T

    @Throws(IOException::class)
    fun writeStagingFileDurable(dir: File, tempFile: File, bytes: ByteArray)

    @Throws(IOException::class)
    fun replaceAtomicallyDurable(dir: File, tempFile: File, targetFile: File)

    @Throws(IOException::class)
    fun writeAtomicDurable(dir: File, targetFile: File, tempFile: File, bytes: ByteArray)

    @Throws(IOException::class)
    fun readBounded(file: File, maxBytes: Int): ByteArray?

    @Throws(IOException::class)
    fun probe(file: File): FilePresence

    @Throws(IOException::class)
    fun probeDirectory(dir: File): DirPresence

    @Throws(IOException::class)
    fun deleteIfExistsDurable(dir: File, file: File)

    @Throws(IOException::class)
    fun listTempFiles(dir: File, prefix: String, suffix: String): List<File>

    @Throws(IOException::class)
    fun fsyncDirectory(dir: File)

    /**
     * Best-effort quarantine helper used after an uncertain commit to leave a cleanup
     * marker on disk even if directory fsync continues to fail.
     */
    fun writeQuarantineMarkerBestEffort(dir: File, targetFile: File, tempFile: File, bytes: ByteArray)

    /**
     * Best-effort quarantine helper used after an uncertain commit to remove ciphertext
     * or staging files even if directory fsync continues to fail.
     */
    fun deleteBestEffort(dir: File, file: File)
}

/**
 * POSIX/Android API 29+ durable atomic file operations.
 *
 * - Distinguishes [NoSuchFileException] from I/O, permission, and non-regular-file errors via
 *   `Files.readAttributes(..., LinkOption.NOFOLLOW_LINKS)` (never uses `Files.exists()`).
 * - Creates missing parent directories step-by-step and fsyncs every newly created directory
 *   and its parent.
 * - Acquires an exclusive OS `FileLock` on `<dir>/.store.lock` for cross-process serialization
 *   (always paired with the in-process canonical `ReentrantLock` to avoid `OverlappingFileLockException`).
 * - Throws [PostRenameSyncException] if `fsyncDirectory` fails after `ATOMIC_MOVE` succeeds.
 */
internal open class PosixFileStorageOps : FileStorageOps {
    override fun ensureDirectory(dir: File) {
        val targetPath = dir.toPath().toAbsolutePath().normalize()
        when (probeDirectoryPath(targetPath)) {
            DirPresence.DIRECTORY -> return
            DirPresence.NON_DIRECTORY -> throw IOException("Storage path is not a directory")
            DirPresence.ABSENT -> Unit
        }

        // Collect all missing directories from target up to the first existing ancestor.
        val missingChain = ArrayList<Path>()
        var cursor: Path? = targetPath
        while (cursor != null) {
            when (probeDirectoryPath(cursor)) {
                DirPresence.DIRECTORY -> break
                DirPresence.NON_DIRECTORY -> throw IOException("Ancestor path is not a directory")
                DirPresence.ABSENT -> {
                    missingChain.add(cursor)
                    cursor = cursor.parent
                }
            }
        }

        // Create from shallowest missing ancestor down to target, fsyncing each dir and its parent.
        for (i in missingChain.lastIndex downTo 0) {
            val toCreate = missingChain[i]
            try {
                Files.createDirectory(toCreate)
            } catch (_: java.nio.file.FileAlreadyExistsException) {
                if (probeDirectoryPath(toCreate) != DirPresence.DIRECTORY) {
                    throw IOException("Storage path is not a directory")
                }
            }
            fsyncDirectory(toCreate.toFile())
            val parent = toCreate.parent
            if (parent != null) {
                fsyncDirectory(parent.toFile())
            }
        }
    }

    override fun <T> withProcessLock(lockFile: File, block: () -> T): T {
        val parent = lockFile.parentFile
        if (parent != null && probeDirectory(parent) != DirPresence.DIRECTORY) {
            throw IOException("Lock file parent directory is unavailable")
        }
        val lockPath = lockFile.toPath()
        if (probe(lockFile) == FilePresence.NON_REGULAR_ENTRY) {
            throw IOException("Store lock path is not a regular file")
        }
        FileChannel.open(
            lockPath,
            StandardOpenOption.CREATE,
            StandardOpenOption.WRITE,
        ).use { channel ->
            val fileLock = channel.lock()
            try {
                return block()
            } finally {
                try {
                    fileLock.release()
                } catch (_: IOException) {
                    // Closing the channel also releases the POSIX lock.
                }
            }
        }
    }

    override fun writeStagingFileDurable(dir: File, tempFile: File, bytes: ByteArray) {
        ensureDirectory(dir)
        val tempPath = tempFile.toPath()
        try {
            FileChannel.open(
                tempPath,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE,
            ).use { channel ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) {
                    channel.write(buffer)
                }
                channel.force(true)
            }
        } catch (e: Exception) {
            try {
                Files.deleteIfExists(tempPath)
            } catch (_: Exception) {
                // Best-effort temp cleanup; primary error still fails closed.
            }
            if (e is IOException) throw e
            throw IOException("Staging file durable write failed")
        }
    }

    override fun replaceAtomicallyDurable(dir: File, tempFile: File, targetFile: File) {
        val tempPath = tempFile.toPath()
        val targetPath = targetFile.toPath()
        var renamed = false
        try {
            Files.move(
                tempPath,
                targetPath,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
            renamed = true
            fsyncDirectory(dir)
        } catch (e: Exception) {
            if (renamed) {
                throw PostRenameSyncException()
            }
            if (e is IOException) throw e
            throw IOException("Atomic replace failed")
        }
    }

    override fun writeAtomicDurable(dir: File, targetFile: File, tempFile: File, bytes: ByteArray) {
        writeStagingFileDurable(dir, tempFile, bytes)
        try {
            replaceAtomicallyDurable(dir, tempFile, targetFile)
        } catch (e: PostRenameSyncException) {
            throw e
        } catch (e: Exception) {
            try {
                Files.deleteIfExists(tempFile.toPath())
            } catch (_: Exception) {
                // Best-effort temp cleanup.
            }
            if (e is IOException) throw e
            throw IOException("Atomic durable write failed")
        }
    }

    override fun readBounded(file: File, maxBytes: Int): ByteArray? {
        when (probe(file)) {
            FilePresence.ABSENT -> return null
            FilePresence.NON_REGULAR_ENTRY -> throw IOException("Persisted target is not a regular file")
            FilePresence.REGULAR_FILE -> Unit
        }
        val path = file.toPath()
        val out = ByteArrayOutputStream()
        val chunk = ByteArray(4096)
        var total = 0
        Files.newInputStream(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { input ->
            while (true) {
                val read = input.read(chunk)
                if (read < 0) break
                total += read
                if (total > maxBytes) {
                    throw IOException("Persisted file exceeds maximum permitted size")
                }
                out.write(chunk, 0, read)
            }
        }
        return out.toByteArray()
    }

    override fun probe(file: File): FilePresence = probePath(file.toPath())

    override fun probeDirectory(dir: File): DirPresence = probeDirectoryPath(dir.toPath())

    override fun deleteIfExistsDurable(dir: File, file: File) {
        when (probe(file)) {
            FilePresence.ABSENT -> return
            FilePresence.NON_REGULAR_ENTRY -> throw IOException("Unexpected non-regular entry at file path")
            FilePresence.REGULAR_FILE -> Unit
        }
        Files.delete(file.toPath())
        if (probeDirectory(dir) == DirPresence.DIRECTORY) {
            fsyncDirectory(dir)
        }
    }

    override fun listTempFiles(dir: File, prefix: String, suffix: String): List<File> {
        when (probeDirectory(dir)) {
            DirPresence.ABSENT -> return emptyList()
            DirPresence.NON_DIRECTORY -> throw IOException("Storage path is not a directory")
            DirPresence.DIRECTORY -> Unit
        }
        val result = ArrayList<File>()
        Files.newDirectoryStream(dir.toPath()).use { stream ->
            for (entry in stream) {
                val name = entry.fileName?.toString() ?: continue
                if (name.startsWith(prefix) && name.endsWith(suffix)) {
                    result.add(entry.toFile())
                }
            }
        }
        return result
    }

    override fun fsyncDirectory(dir: File) {
        val dirPath = dir.toPath()
        if (probeDirectoryPath(dirPath) != DirPresence.DIRECTORY) {
            throw IOException("Cannot fsync non-directory path")
        }
        FileChannel.open(dirPath, StandardOpenOption.READ).use { channel ->
            channel.force(true)
        }
    }

    override fun writeQuarantineMarkerBestEffort(
        dir: File,
        targetFile: File,
        tempFile: File,
        bytes: ByteArray,
    ) {
        val tempPath = tempFile.toPath()
        val targetPath = targetFile.toPath()
        try {
            FileChannel.open(
                tempPath,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE,
            ).use { channel ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) {
                    channel.write(buffer)
                }
                channel.force(true)
            }
            Files.move(
                tempPath,
                targetPath,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
            try {
                fsyncDirectory(dir)
            } catch (_: Exception) {
                // Best-effort sync during quarantine; marker entry is already in place.
            }
        } catch (_: Exception) {
            try {
                Files.deleteIfExists(tempPath)
            } catch (_: Exception) {
                // Best-effort cleanup.
            }
        }
    }

    override fun deleteBestEffort(dir: File, file: File) {
        try {
            if (probe(file) == FilePresence.REGULAR_FILE) {
                Files.deleteIfExists(file.toPath())
                try {
                    fsyncDirectory(dir)
                } catch (_: Exception) {
                    // Best-effort sync during quarantine.
                }
            }
        } catch (_: Exception) {
            // Best-effort deletion during quarantine.
        }
    }

    private fun probePath(path: Path): FilePresence {
        return try {
            val attrs = Files.readAttributes(
                path,
                BasicFileAttributes::class.java,
                LinkOption.NOFOLLOW_LINKS,
            )
            if (attrs.isRegularFile) FilePresence.REGULAR_FILE else FilePresence.NON_REGULAR_ENTRY
        } catch (_: NoSuchFileException) {
            val parent = path.parent
            if (parent != null && probeDirectoryPath(parent) == DirPresence.NON_DIRECTORY) {
                throw IOException("Parent path is not a directory")
            }
            FilePresence.ABSENT
        } catch (e: IOException) {
            throw e
        } catch (e: SecurityException) {
            throw IOException("Security error probing file", e)
        }
    }

    private fun probeDirectoryPath(path: Path): DirPresence {
        return try {
            val attrs = Files.readAttributes(
                path,
                BasicFileAttributes::class.java,
                LinkOption.NOFOLLOW_LINKS,
            )
            if (attrs.isDirectory) DirPresence.DIRECTORY else DirPresence.NON_DIRECTORY
        } catch (_: NoSuchFileException) {
            // On POSIX/OpenJDK, ENOTDIR on an ancestor can also surface as NoSuchFileException.
            // Verify that the nearest existing ancestor is actually a directory before reporting ABSENT.
            var ancestor: Path? = path.parent
            while (ancestor != null) {
                try {
                    val parentAttrs = Files.readAttributes(
                        ancestor,
                        BasicFileAttributes::class.java,
                        LinkOption.NOFOLLOW_LINKS,
                    )
                    if (!parentAttrs.isDirectory) {
                        throw IOException("Ancestor path is not a directory")
                    }
                    break
                } catch (_: NoSuchFileException) {
                    ancestor = ancestor.parent
                }
            }
            DirPresence.ABSENT
        } catch (e: IOException) {
            throw e
        } catch (e: SecurityException) {
            throw IOException("Security error probing directory", e)
        }
    }

    companion object {
        internal const val LOCK_FILE_NAME: String = ".store.lock"
    }
}
