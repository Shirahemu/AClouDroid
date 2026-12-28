package app.acloudroid.suite.securestorage.integration

import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

/**
 * Deterministic fault-injecting subclass of [PosixMediaCacheFileOps] for JVM fault,
 * quota-eviction, symlink, and concurrency barrier tests.
 */
internal class FaultInjectingMediaCacheFileOps : PosixMediaCacheFileOps() {
    @Volatile var failNextDelete: Boolean = false
    @Volatile var failAllDeletes: Boolean = false
    @Volatile var failNextAtomicPublish: Boolean = false
    @Volatile var failNextFsync: Boolean = false
    @Volatile var failNextListEntries: Boolean = false
    @Volatile var onBeforeAtomicPublish: ((targetFile: File) -> Unit)? = null
    @Volatile var onBeforeDelete: ((entry: File) -> Unit)? = null

    val atomicPublishCount: AtomicInteger = AtomicInteger(0)
    val deleteCount: AtomicInteger = AtomicInteger(0)

    override fun atomicPublishDurable(dir: File, tempFile: File, targetFile: File) {
        onBeforeAtomicPublish?.invoke(targetFile)
        if (failNextAtomicPublish) {
            failNextAtomicPublish = false
            throw IOException("Injected atomic publish failure")
        }
        atomicPublishCount.incrementAndGet()
        super.atomicPublishDurable(dir, tempFile, targetFile)
    }

    override fun deleteEntryNoFollowDurable(parentDir: File, entry: File) {
        onBeforeDelete?.invoke(entry)
        if (failAllDeletes) {
            throw IOException("Injected persistent delete failure")
        }
        if (failNextDelete) {
            failNextDelete = false
            throw IOException("Injected delete failure")
        }
        deleteCount.incrementAndGet()
        super.deleteEntryNoFollowDurable(parentDir, entry)
    }

    override fun fsyncDirectoryNoFollow(dir: File) {
        if (failNextFsync) {
            failNextFsync = false
            throw IOException("Injected directory fsync failure")
        }
        super.fsyncDirectoryNoFollow(dir)
    }

    override fun listEntriesNoFollow(dir: File): List<java.nio.file.Path> {
        if (failNextListEntries) {
            failNextListEntries = false
            throw IOException("Injected directory enumeration failure")
        }
        return super.listEntriesNoFollow(dir)
    }
}
