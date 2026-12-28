package app.acloudroid.suite.securestorage

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardOpenOption

/**
 * Deterministic fault-injecting wrapper around [PosixFileStorageOps] for JVM crash/interruption
 * and cleanup retry tests.
 */
internal class FaultInjectingFileStorageOps(
    private val delegate: FileStorageOps = PosixFileStorageOps(),
) : FileStorageOps {
    @Volatile var failWriteBeforeRenameForFileName: String? = null
    @Volatile var leaveOrphanTempOnWriteFailure: Boolean = false
    @Volatile var failDeleteForFileName: String? = null
    @Volatile var failExistsCheck: Boolean = false
    @Volatile var failFsyncDirectory: Boolean = false

    override fun ensureDirectory(dir: File) {
        delegate.ensureDirectory(dir)
    }

    override fun writeAtomicDurable(dir: File, targetFile: File, tempFile: File, bytes: ByteArray) {
        if (failWriteBeforeRenameForFileName == targetFile.name) {
            failWriteBeforeRenameForFileName = null
            if (leaveOrphanTempOnWriteFailure) {
                delegate.ensureDirectory(dir)
                Files.write(
                    tempFile.toPath(),
                    bytes.copyOf(minOf(bytes.size, 16)),
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE,
                )
            }
            throw IOException("Injected interrupted write before atomic rename")
        }
        delegate.writeAtomicDurable(dir, targetFile, tempFile, bytes)
    }

    override fun readBounded(file: File, maxBytes: Int): ByteArray? =
        delegate.readBounded(file, maxBytes)

    override fun exists(file: File): Boolean {
        if (failExistsCheck) {
            throw IOException("Injected filesystem exists failure")
        }
        return delegate.exists(file)
    }

    override fun deleteIfExistsDurable(dir: File, file: File) {
        if (failDeleteForFileName == file.name) {
            failDeleteForFileName = null
            throw IOException("Injected delete failure")
        }
        delegate.deleteIfExistsDurable(dir, file)
    }

    override fun listTempFiles(dir: File, prefix: String, suffix: String): List<File> =
        delegate.listTempFiles(dir, prefix, suffix)

    override fun fsyncDirectory(dir: File) {
        if (failFsyncDirectory) {
            failFsyncDirectory = false
            throw IOException("Injected directory fsync failure")
        }
        delegate.fsyncDirectory(dir)
    }
}
