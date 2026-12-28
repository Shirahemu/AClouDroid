package app.acloudroid.suite.securestorage

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/**
 * Deterministic fault-injecting subclass of [PosixFileStorageOps] for JVM crash/interruption,
 * I/O error, durable intent, quarantine, parent-directory fsync, and barrier concurrency tests.
 *
 * Subclassing [PosixFileStorageOps] ensures overrides of [fsyncDirectory] also intercept internal
 * fsync calls made by [ensureDirectory], [replaceAtomicallyDurable], and [deleteIfExistsDurable].
 */
internal class FaultInjectingFileStorageOps : PosixFileStorageOps() {
    @Volatile var failNextStagingWrite: Boolean = false
    @Volatile var leaveOrphanTempOnStagingFailure: Boolean = false
    @Volatile var failWriteBeforeRenameForFileName: String? = null
    @Volatile var failDeleteForFileName: String? = null
    @Volatile var failProbeForFileName: String? = null
    @Volatile var failReadForFileName: String? = null
    @Volatile var failFsyncDirectory: Boolean = false
    @Volatile var failNextFsyncForDirName: String? = null
    @Volatile var failPostRenameFsyncForFileName: String? = null
    @Volatile var failQuarantineMarkerWrite: Boolean = false
    @Volatile var failQuarantineDelete: Boolean = false
    @Volatile var failNextPreBlockProcessLockOpen: Boolean = false
    @Volatile var failNextPostBlockProcessLockClose: Boolean = false

    @Volatile var onBeforeReplaceAtomic: ((targetFile: File) -> Unit)? = null
    @Volatile var onAfterWriteAtomic: ((targetFile: File) -> Unit)? = null

    val fsyncedDirectories: MutableList<String> = CopyOnWriteArrayList()
    val replaceCountForSessionFile: AtomicInteger = AtomicInteger(0)

    @Volatile private var currentReplaceTargetName: String? = null

    override fun <T> withProcessLock(lockFile: File, block: () -> T): T {
        if (failNextPreBlockProcessLockOpen) {
            failNextPreBlockProcessLockOpen = false
            throw IOException("Injected pre-block process lock open failure")
        }
        val result = super.withProcessLock(lockFile, block)
        if (failNextPostBlockProcessLockClose) {
            failNextPostBlockProcessLockClose = false
            throw IOException("Injected post-block process lock close failure")
        }
        return result
    }

    override fun writeStagingFileDurable(dir: File, tempFile: File, bytes: ByteArray) {
        if (failNextStagingWrite) {
            failNextStagingWrite = false
            if (leaveOrphanTempOnStagingFailure) {
                super.ensureDirectory(dir)
                Files.write(
                    tempFile.toPath(),
                    bytes.copyOf(minOf(bytes.size, 16)),
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE,
                )
            }
            throw IOException("Injected staging file write failure")
        }
        super.writeStagingFileDurable(dir, tempFile, bytes)
    }

    override fun replaceAtomicallyDurable(dir: File, tempFile: File, targetFile: File) {
        onBeforeReplaceAtomic?.invoke(targetFile)
        if (targetFile.name == AndroidKeystoreSessionStore.SESSION_FILE_NAME) {
            replaceCountForSessionFile.incrementAndGet()
        }
        currentReplaceTargetName = targetFile.name
        try {
            super.replaceAtomicallyDurable(dir, tempFile, targetFile)
        } finally {
            currentReplaceTargetName = null
        }
    }

    override fun writeAtomicDurable(dir: File, targetFile: File, tempFile: File, bytes: ByteArray) {
        if (failWriteBeforeRenameForFileName == targetFile.name) {
            failWriteBeforeRenameForFileName = null
            throw IOException("Injected interrupted write before atomic rename")
        }
        super.writeAtomicDurable(dir, targetFile, tempFile, bytes)
        onAfterWriteAtomic?.invoke(targetFile)
    }

    override fun readBounded(file: File, maxBytes: Int): ByteArray? {
        if (failReadForFileName == file.name) {
            throw IOException("Injected file read IO error")
        }
        return super.readBounded(file, maxBytes)
    }

    override fun probe(file: File): FilePresence {
        if (failProbeForFileName == file.name) {
            throw IOException("Injected file probe IO error")
        }
        return super.probe(file)
    }

    override fun deleteIfExistsDurable(dir: File, file: File) {
        if (failDeleteForFileName == file.name) {
            failDeleteForFileName = null
            throw IOException("Injected delete failure")
        }
        super.deleteIfExistsDurable(dir, file)
    }

    override fun fsyncDirectory(dir: File) {
        val canonical = try {
            dir.canonicalFile.path
        } catch (_: IOException) {
            dir.toPath().toAbsolutePath().normalize().toString()
        }
        fsyncedDirectories.add(canonical)

        val targetName = currentReplaceTargetName
        if (targetName != null && failPostRenameFsyncForFileName == targetName) {
            failPostRenameFsyncForFileName = null
            throw IOException("Injected post-rename directory fsync failure")
        }
        if (failNextFsyncForDirName == dir.name) {
            failNextFsyncForDirName = null
            throw IOException("Injected directory fsync failure for ${dir.name}")
        }
        if (failFsyncDirectory) {
            failFsyncDirectory = false
            throw IOException("Injected directory fsync failure")
        }
        super.fsyncDirectory(dir)
    }

    override fun writeQuarantineMarkerBestEffort(
        dir: File,
        targetFile: File,
        tempFile: File,
        bytes: ByteArray,
    ) {
        if (failQuarantineMarkerWrite) {
            return
        }
        super.writeQuarantineMarkerBestEffort(dir, targetFile, tempFile, bytes)
    }

    override fun deleteBestEffort(dir: File, file: File) {
        if (failQuarantineDelete) {
            return
        }
        super.deleteBestEffort(dir, file)
    }
}
