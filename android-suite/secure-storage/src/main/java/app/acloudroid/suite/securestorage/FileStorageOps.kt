package app.acloudroid.suite.securestorage

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

internal interface FileStorageOps {
    @Throws(IOException::class)
    fun ensureDirectory(dir: File)

    @Throws(IOException::class)
    fun writeAtomicDurable(dir: File, targetFile: File, tempFile: File, bytes: ByteArray)

    @Throws(IOException::class)
    fun readBounded(file: File, maxBytes: Int): ByteArray?

    @Throws(IOException::class)
    fun exists(file: File): Boolean

    @Throws(IOException::class)
    fun deleteIfExistsDurable(dir: File, file: File)

    @Throws(IOException::class)
    fun listTempFiles(dir: File, prefix: String, suffix: String): List<File>

    @Throws(IOException::class)
    fun fsyncDirectory(dir: File)
}

/**
 * POSIX/Android API 29+ durable atomic file operations.
 *
 * Ensures every write follows: create unique temp file -> write all bytes -> `fsync(file)` ->
 * atomic rename (`ATOMIC_MOVE`, `REPLACE_EXISTING`) -> `fsync(parentDir)`.
 */
internal class PosixFileStorageOps : FileStorageOps {
    override fun ensureDirectory(dir: File) {
        val path = dir.toPath()
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
                throw IOException("Storage path is not a directory")
            }
            return
        }
        Files.createDirectories(path)
        val parent = dir.parentFile
        if (parent != null && parent.isDirectory) {
            fsyncDirectoryBestEffortParent(parent)
        }
    }

    override fun writeAtomicDurable(dir: File, targetFile: File, tempFile: File, bytes: ByteArray) {
        ensureDirectory(dir)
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
            fsyncDirectory(dir)
        } catch (e: Exception) {
            try {
                Files.deleteIfExists(tempPath)
            } catch (_: Exception) {
                // Best-effort temp cleanup; primary error still fails closed.
            }
            if (e is IOException) throw e
            throw IOException("Atomic durable write failed")
        }
    }

    override fun readBounded(file: File, maxBytes: Int): ByteArray? {
        val path = file.toPath()
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            return null
        }
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Persisted target is not a regular file")
        }
        val out = ByteArrayOutputStream()
        val chunk = ByteArray(4096)
        var total = 0
        Files.newInputStream(path, StandardOpenOption.READ).use { input ->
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

    override fun exists(file: File): Boolean =
        Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)

    override fun deleteIfExistsDurable(dir: File, file: File) {
        val path = file.toPath()
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            return
        }
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Unexpected directory at file path")
        }
        Files.delete(path)
        if (Files.isDirectory(dir.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            fsyncDirectory(dir)
        }
    }

    override fun listTempFiles(dir: File, prefix: String, suffix: String): List<File> {
        val dirPath = dir.toPath()
        if (!Files.exists(dirPath, LinkOption.NOFOLLOW_LINKS)) {
            return emptyList()
        }
        if (!Files.isDirectory(dirPath, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Storage path is not a directory")
        }
        val result = ArrayList<File>()
        Files.newDirectoryStream(dirPath).use { stream ->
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
        if (!Files.isDirectory(dirPath, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Cannot fsync non-directory path")
        }
        FileChannel.open(dirPath, StandardOpenOption.READ).use { channel ->
            channel.force(true)
        }
    }

    private fun fsyncDirectoryBestEffortParent(parent: File) {
        try {
            FileChannel.open(parent.toPath(), StandardOpenOption.READ).use { channel ->
                channel.force(true)
            }
        } catch (_: Exception) {
            // Parent outside our private subdirectory may not permit O_RDONLY fsync on all platforms.
        }
    }
}
