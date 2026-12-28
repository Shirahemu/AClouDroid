package app.acloudroid.suite.securestorage.integration

import android.content.Context
import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.DirPresence
import app.acloudroid.suite.securestorage.FilePresence
import app.acloudroid.suite.securestorage.PosixFileStorageOps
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
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock

/**
 * Single-assignment fail-closed [EpochLivenessOracle] holder to break construction-time cycles
 * between [ColdStartSessionCoordinator] and [GenerationScopedMediaCache].
 *
 * Until [bind] is called once, [currentSnapshot] always reports [LifecycleGateState.CLOSED_COLD_START]
 * with no active generation (fail-closed).
 */
class SingleBindLivenessOracle : EpochLivenessOracle {
    private val ref = AtomicReference<EpochLivenessOracle?>(null)

    fun bind(oracle: EpochLivenessOracle): Boolean = ref.compareAndSet(null, oracle)

    override fun currentSnapshot(): LifecycleGateSnapshot =
        ref.get()?.currentSnapshot() ?: CLOSED_FALLBACK

    companion object {
        private val CLOSED_FALLBACK = LifecycleGateSnapshot(
            state = LifecycleGateState.CLOSED_COLD_START,
            epoch = LifecycleEpoch(0L),
            activeGeneration = null,
        )
    }
}

/**
 * Internal filesystem operations seam for [GenerationScopedMediaCache], enabling deterministic
 * fault injection and concurrency barrier tests without exposing paths or FDs publicly.
 */
internal interface MediaCacheFileOps {
    @Throws(IOException::class)
    fun ensureDirectoryNoFollow(dir: File)

    @Throws(IOException::class)
    fun probeDirectoryNoFollow(dir: File): DirPresence

    @Throws(IOException::class)
    fun probeFileNoFollow(file: File): FilePresence

    @Throws(IOException::class)
    fun regularFileSizeNoFollow(file: File): Long

    @Throws(IOException::class)
    fun openNewStagingChannel(tempFile: File): FileChannel

    @Throws(IOException::class)
    fun atomicPublishDurable(dir: File, tempFile: File, targetFile: File)

    @Throws(IOException::class)
    fun deleteEntryNoFollowDurable(parentDir: File, entry: File)

    fun deleteBestEffortNoFollow(entry: File)

    @Throws(IOException::class)
    fun listEntriesNoFollow(dir: File): List<Path>

    @Throws(IOException::class)
    fun fsyncDirectoryNoFollow(dir: File)
}

internal open class PosixMediaCacheFileOps : MediaCacheFileOps {
    private val baseOps = PosixFileStorageOps()

    override fun ensureDirectoryNoFollow(dir: File) {
        baseOps.ensureDirectory(dir)
    }

    override fun probeDirectoryNoFollow(dir: File): DirPresence =
        baseOps.probeDirectory(dir)

    override fun probeFileNoFollow(file: File): FilePresence =
        baseOps.probe(file)

    override fun regularFileSizeNoFollow(file: File): Long {
        val attrs = Files.readAttributes(
            file.toPath(),
            BasicFileAttributes::class.java,
            LinkOption.NOFOLLOW_LINKS,
        )
        if (!attrs.isRegularFile) {
            throw SymlinkOrNonRegularException()
        }
        return attrs.size()
    }

    override fun openNewStagingChannel(tempFile: File): FileChannel =
        FileChannel.open(
            tempFile.toPath(),
            StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE,
            LinkOption.NOFOLLOW_LINKS,
        )

    override fun atomicPublishDurable(dir: File, tempFile: File, targetFile: File) {
        Files.move(
            tempFile.toPath(),
            targetFile.toPath(),
            StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING,
        )
        fsyncDirectoryNoFollow(dir)
    }

    override fun deleteEntryNoFollowDurable(parentDir: File, entry: File) {
        val path = entry.toPath()
        try {
            // Do not follow symlinks: check attributes with NOFOLLOW_LINKS.
            val attrs = Files.readAttributes(
                path,
                BasicFileAttributes::class.java,
                LinkOption.NOFOLLOW_LINKS,
            )
            if (attrs.isRegularFile) {
                entry.setWritable(true, true)
            }
            Files.delete(path)
        } catch (_: NoSuchFileException) {
            return
        }
        if (probeDirectoryNoFollow(parentDir) == DirPresence.DIRECTORY) {
            fsyncDirectoryNoFollow(parentDir)
        }
    }

    override fun deleteBestEffortNoFollow(entry: File) {
        try {
            val path = entry.toPath()
            val attrs = Files.readAttributes(
                path,
                BasicFileAttributes::class.java,
                LinkOption.NOFOLLOW_LINKS,
            )
            if (attrs.isRegularFile) {
                entry.setWritable(true, true)
            }
            Files.deleteIfExists(path)
        } catch (_: Exception) {
            // Best-effort cleanup only.
        }
    }

    override fun listEntriesNoFollow(dir: File): List<Path> {
        when (probeDirectoryNoFollow(dir)) {
            DirPresence.ABSENT -> return emptyList()
            DirPresence.NON_DIRECTORY -> throw SymlinkOrNonRegularException()
            DirPresence.DIRECTORY -> Unit
        }
        val result = ArrayList<Path>()
        Files.newDirectoryStream(dir.toPath()).use { stream ->
            for (entry in stream) {
                result.add(entry)
            }
        }
        return result
    }

    override fun fsyncDirectoryNoFollow(dir: File) {
        baseOps.fsyncDirectory(dir)
    }
}

internal class SymlinkOrNonRegularException : IOException("Symlink or non-regular filesystem entry")

/**
 * Private, no-backup, generation-scoped media cache with bounded chunk sink, strict quotas,
 * `NOFOLLOW_LINKS` enforcement, container magic/type/length validation, orphan cleanup, and
 * epoch-fenced presentation reads.
 *
 * Strictly forbids SAF/export APIs, native FD exposure, external storage, and cloud mutations.
 */
class GenerationScopedMediaCache internal constructor(
    override val namespaceId: String,
    private val cacheRootDir: File,
    private val livenessOracle: EpochLivenessOracle,
    private val quota: MediaQuotaConfig = MediaQuotaConfig(),
    private val fileOps: MediaCacheFileOps = PosixMediaCacheFileOps(),
) : PrivateCacheNamespaceCleaner, MediaPresentationReader {

    private val cacheLock = ReentrantLock()
    private val activeTempFileNames = HashSet<String>()
    private var inFlightBytes: Long = 0L

    /**
     * Opens a bounded, epoch- and generation-scoped [BoundedMediaSink] for writing a single
     * media artifact into `cacheRootDir/gen_<generation>/`.
     */
    fun openSink(request: MediaWriteRequest): IntegrationResult<BoundedMediaSink> {
        val maxEntryBytes = quota.maxEntryBytesFor(request.assetKey.variant, request.maxBytesOverride)
            ?: return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
        if (request.expectedLength != null) {
            if (request.expectedLength <= 0L) {
                return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
            }
            if (request.expectedLength > maxEntryBytes) {
                return IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED)
            }
        }

        cacheLock.lock()
        try {
            val epochCheck = verifyActiveEpochLocked(request.epoch, request.generation)
            if (epochCheck != null) return IntegrationResult.Failure(epochCheck)

            val genDir = generationDir(request.generation)
            val dirCheck = ensureSafeGenerationDirLocked(genDir)
            if (dirCheck != null) return IntegrationResult.Failure(dirCheck)

            val tempFileName = "$TEMP_PREFIX${UUID.randomUUID()}$TEMP_SUFFIX"
            val tempFile = File(genDir, tempFileName)
            val channel = try {
                fileOps.openNewStagingChannel(tempFile)
            } catch (_: SymlinkOrNonRegularException) {
                return IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED)
            } catch (_: Exception) {
                return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }

            activeTempFileNames.add(tempFileName)
            return IntegrationResult.Success(
                GenerationBoundedSink(
                    request = request,
                    genDir = genDir,
                    tempFile = tempFile,
                    tempFileName = tempFileName,
                    channel = channel,
                    maxEntryBytes = maxEntryBytes,
                ),
            )
        } finally {
            cacheLock.unlock()
        }
    }

    /**
     * Sweeps orphan `.tmp.*.part` staging files in the active generation (excluding currently
     * open sinks) and removes any stale `gen_*` directories from prior generations.
     */
    fun sweepOrphans(
        expectedEpoch: LifecycleEpoch,
        expectedGeneration: AccountGeneration,
    ): IntegrationResult<Int> {
        cacheLock.lock()
        try {
            val epochCheck = verifyActiveEpochLocked(expectedEpoch, expectedGeneration)
            if (epochCheck != null) return IntegrationResult.Failure(epochCheck)

            return try {
                when (fileOps.probeDirectoryNoFollow(cacheRootDir)) {
                    DirPresence.ABSENT -> return IntegrationResult.Success(0)
                    DirPresence.NON_DIRECTORY ->
                        return IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    DirPresence.DIRECTORY -> Unit
                }

                var removed = 0
                val expectedGenDirName = generationDirName(expectedGeneration)
                for (entryPath in fileOps.listEntriesNoFollow(cacheRootDir)) {
                    val name = entryPath.fileName?.toString() ?: continue
                    val entryFile = entryPath.toFile()
                    val attrs = Files.readAttributes(
                        entryPath,
                        BasicFileAttributes::class.java,
                        LinkOption.NOFOLLOW_LINKS,
                    )
                    if (attrs.isSymbolicLink) {
                        fileOps.deleteEntryNoFollowDurable(cacheRootDir, entryFile)
                        removed += 1
                    } else if (attrs.isDirectory && name == expectedGenDirName) {
                        for (childPath in fileOps.listEntriesNoFollow(entryFile)) {
                            val childName = childPath.fileName?.toString() ?: continue
                            if (childName.startsWith(TEMP_PREFIX) &&
                                childName.endsWith(TEMP_SUFFIX) &&
                                !activeTempFileNames.contains(childName)
                            ) {
                                fileOps.deleteEntryNoFollowDurable(entryFile, childPath.toFile())
                                removed += 1
                            }
                        }
                    } else {
                        // Any stale generation directory or stray entry outside active generation.
                        deleteRecursivelyNoFollowLocked(cacheRootDir, entryFile)
                        removed += 1
                    }
                }
                IntegrationResult.Success(removed)
            } catch (_: SymlinkOrNonRegularException) {
                IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED)
            } catch (_: Exception) {
                IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }
        } finally {
            cacheLock.unlock()
        }
    }

    override fun deleteAllNamespacesDurable(): IntegrationResult<Unit> {
        cacheLock.lock()
        try {
            // Invalidate active temp tracking immediately; any open sink will observe stale epoch.
            activeTempFileNames.clear()
            inFlightBytes = 0L

            return try {
                when (fileOps.probeDirectoryNoFollow(cacheRootDir)) {
                    DirPresence.ABSENT -> return IntegrationResult.Success(Unit)
                    DirPresence.NON_DIRECTORY ->
                        return IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    DirPresence.DIRECTORY -> Unit
                }

                for (entryPath in fileOps.listEntriesNoFollow(cacheRootDir)) {
                    deleteRecursivelyNoFollowLocked(cacheRootDir, entryPath.toFile())
                }
                fileOps.fsyncDirectoryNoFollow(cacheRootDir)

                // Verify zero entries remain.
                if (fileOps.listEntriesNoFollow(cacheRootDir).isNotEmpty()) {
                    return IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
                }
                IntegrationResult.Success(Unit)
            } catch (_: SymlinkOrNonRegularException) {
                IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED)
            } catch (_: Exception) {
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
            }
        } finally {
            cacheLock.unlock()
        }
    }

    override fun hasAnyArtifacts(): IntegrationResult<Boolean> {
        cacheLock.lock()
        try {
            return try {
                when (fileOps.probeDirectoryNoFollow(cacheRootDir)) {
                    DirPresence.ABSENT -> IntegrationResult.Success(false)
                    DirPresence.NON_DIRECTORY ->
                        IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    DirPresence.DIRECTORY ->
                        IntegrationResult.Success(fileOps.listEntriesNoFollow(cacheRootDir).isNotEmpty())
                }
            } catch (_: SymlinkOrNonRegularException) {
                IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED)
            } catch (_: Exception) {
                IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }
        } finally {
            cacheLock.unlock()
        }
    }

    override fun readVerifiedBytes(
        entry: PublishedMediaEntry,
        expectedEpoch: LifecycleEpoch,
        maxReadBytes: Int,
    ): IntegrationResult<ByteArray> {
        if (maxReadBytes <= 0) {
            return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
        }
        if (entry.epoch != expectedEpoch) {
            return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
        }
        if (entry.actualLength <= 0L || entry.actualLength > maxReadBytes.toLong()) {
            return IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED)
        }

        val out = ByteArrayOutputStream(entry.actualLength.toInt().coerceAtMost(64 * 1024))
        val readResult = readVerifiedChunks(
            entry = entry,
            expectedEpoch = expectedEpoch,
            chunkSize = minOf(quota.maxChunkBytes, maxReadBytes),
        ) { buf, count ->
            out.write(buf, 0, count)
        }
        return when (readResult) {
            is IntegrationResult.Failure -> readResult
            is IntegrationResult.Success -> IntegrationResult.Success(out.toByteArray())
        }
    }

    override fun readVerifiedChunks(
        entry: PublishedMediaEntry,
        expectedEpoch: LifecycleEpoch,
        chunkSize: Int,
        consumer: (ByteArray, Int) -> Unit,
    ): IntegrationResult<Long> {
        if (chunkSize !in 1..quota.maxChunkBytes) {
            return IntegrationResult.Failure(IntegrationErrorCode.CHUNK_LIMIT_EXCEEDED)
        }
        if (entry.epoch != expectedEpoch) {
            return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
        }
        if (entry.actualLength <= 0L) {
            return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
        }

        cacheLock.lock()
        try {
            val epochCheck = verifyActiveEpochLocked(expectedEpoch, entry.generation)
            if (epochCheck != null) return IntegrationResult.Failure(epochCheck)

            val genDir = generationDir(entry.generation)
            val targetFile = File(genDir, entry.assetKey.safeStorageFileName)

            return try {
                when (fileOps.probeDirectoryNoFollow(cacheRootDir)) {
                    DirPresence.ABSENT -> return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
                    DirPresence.NON_DIRECTORY ->
                        return IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    DirPresence.DIRECTORY -> Unit
                }
                when (fileOps.probeDirectoryNoFollow(genDir)) {
                    DirPresence.ABSENT -> return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
                    DirPresence.NON_DIRECTORY ->
                        return IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    DirPresence.DIRECTORY -> Unit
                }
                when (fileOps.probeFileNoFollow(targetFile)) {
                    FilePresence.ABSENT -> return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
                    FilePresence.NON_REGULAR_ENTRY ->
                        return IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    FilePresence.REGULAR_FILE -> Unit
                }

                val diskSize = fileOps.regularFileSizeNoFollow(targetFile)
                if (diskSize != entry.actualLength) {
                    return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
                }

                val buffer = ByteArray(chunkSize)
                val headerProbe = ByteArray(MediaContentValidator.MAGIC_PROBE_BYTES)
                var headerProbeLen = 0
                var totalRead = 0L

                Files.newInputStream(
                    targetFile.toPath(),
                    StandardOpenOption.READ,
                    LinkOption.NOFOLLOW_LINKS,
                ).use { input ->
                    while (true) {
                        val liveCheck = verifyActiveEpochLocked(expectedEpoch, entry.generation)
                        if (liveCheck != null) return IntegrationResult.Failure(liveCheck)

                        val n = input.read(buffer)
                        if (n < 0) break
                        if (n == 0) continue

                        totalRead += n.toLong()
                        if (totalRead > entry.actualLength) {
                            return IntegrationResult.Failure(
                                IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                            )
                        }
                        if (headerProbeLen < headerProbe.size) {
                            val toCopy = minOf(n, headerProbe.size - headerProbeLen)
                            System.arraycopy(buffer, 0, headerProbe, headerProbeLen, toCopy)
                            headerProbeLen += toCopy
                        }
                        consumer(buffer, n)
                    }
                }

                if (totalRead != entry.actualLength) {
                    return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
                }
                val detected = MediaContentValidator.detectMagic(headerProbe, headerProbeLen)
                if (detected != entry.detectedMagic) {
                    return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
                }
                val finalCheck = verifyActiveEpochLocked(expectedEpoch, entry.generation)
                if (finalCheck != null) return IntegrationResult.Failure(finalCheck)

                IntegrationResult.Success(totalRead)
            } catch (_: SymlinkOrNonRegularException) {
                IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED)
            } catch (_: Exception) {
                IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }
        } finally {
            cacheLock.unlock()
        }
    }

    internal fun committedFileCountForGeneration(generation: AccountGeneration): Int {
        cacheLock.lock()
        try {
            val genDir = generationDir(generation)
            if (fileOps.probeDirectoryNoFollow(genDir) != DirPresence.DIRECTORY) return 0
            return fileOps.listEntriesNoFollow(genDir).count { path ->
                val name = path.fileName?.toString() ?: ""
                name.endsWith(TrustedMediaAssetKey.COMMITTED_SUFFIX)
            }
        } catch (_: Exception) {
            return 0
        } finally {
            cacheLock.unlock()
        }
    }

    private inner class GenerationBoundedSink(
        private val request: MediaWriteRequest,
        private val genDir: File,
        private val tempFile: File,
        private val tempFileName: String,
        private var channel: FileChannel?,
        private val maxEntryBytes: Long,
    ) : BoundedMediaSink {

        private val sinkLock = Any()
        private val headerProbe = ByteArray(MediaContentValidator.MAGIC_PROBE_BYTES)
        private var headerProbeLen: Int = 0
        private var writtenBytes: Long = 0L
        private var reservedInFlightBytes: Long = 0L
        private var finished: Boolean = false

        override fun writeChunk(chunk: ByteArray): IntegrationResult<Unit> = synchronized(sinkLock) {
            if (finished) {
                return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
            }
            if (chunk.size > quota.maxChunkBytes) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.CHUNK_LIMIT_EXCEEDED)
            }
            val liveError = checkActiveEpoch(request.epoch, request.generation)
            if (liveError != null) {
                abortLocked()
                return IntegrationResult.Failure(liveError)
            }
            if (chunk.isEmpty()) {
                return IntegrationResult.Success(Unit)
            }

            val nextTotal = writtenBytes + chunk.size.toLong()
            if (nextTotal > maxEntryBytes) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED)
            }
            if (request.expectedLength != null && nextTotal > request.expectedLength) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
            }

            // Enforce global in-flight staging budget across concurrent open sinks.
            cacheLock.lock()
            val withinGlobalInFlight = try {
                if (inFlightBytes + chunk.size.toLong() > quota.maxTotalCacheBytes) {
                    false
                } else {
                    inFlightBytes += chunk.size.toLong()
                    reservedInFlightBytes += chunk.size.toLong()
                    true
                }
            } finally {
                cacheLock.unlock()
            }
            if (!withinGlobalInFlight) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED)
            }

            // Capture leading bytes for early HTML/XML rejection and magic detection.
            if (headerProbeLen < headerProbe.size) {
                val toCopy = minOf(chunk.size, headerProbe.size - headerProbeLen)
                System.arraycopy(chunk, 0, headerProbe, headerProbeLen, toCopy)
                headerProbeLen += toCopy
                if (MediaContentValidator.isHtmlOrXmlErrorPayload(headerProbe, headerProbeLen)) {
                    abortLocked()
                    return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
                }
            }

            val ch = channel
            if (ch == null) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }

            try {
                val buf = ByteBuffer.wrap(chunk)
                while (buf.hasRemaining()) {
                    ch.write(buf)
                }
                writtenBytes = nextTotal
            } catch (_: Exception) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }

            IntegrationResult.Success(Unit)
        }

        override fun commit(): IntegrationResult<PublishedMediaEntry> = synchronized(sinkLock) {
            if (finished) {
                return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
            }
            if (writtenBytes <= 0L) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
            }
            if (request.expectedLength != null && writtenBytes != request.expectedLength) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
            }

            val detectedMagic = MediaContentValidator.validatePayloadHeader(
                prefix = headerProbe,
                length = headerProbeLen,
                expectedKind = request.expectedKind,
                declaredContentType = request.declaredContentType,
            )
            if (detectedMagic == null) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
            }

            val ch = channel
            if (ch == null) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }

            // Flush & fsync staging file before acquiring cacheLock for atomic publish.
            try {
                ch.force(true)
                ch.close()
                channel = null
            } catch (_: Exception) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }

            // Final epoch + no-follow + actual-length + quota + atomic publish under cacheLock.
            cacheLock.lock()
            try {
                val liveError = verifyActiveEpochLocked(request.epoch, request.generation)
                if (liveError != null) {
                    cleanupTempOnCommitFailureLocked()
                    return IntegrationResult.Failure(liveError)
                }

                if (fileOps.probeDirectoryNoFollow(cacheRootDir) != DirPresence.DIRECTORY ||
                    fileOps.probeDirectoryNoFollow(genDir) != DirPresence.DIRECTORY
                ) {
                    cleanupTempOnCommitFailureLocked()
                    return IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                }

                val onDiskSize = try {
                    fileOps.regularFileSizeNoFollow(tempFile)
                } catch (_: SymlinkOrNonRegularException) {
                    cleanupTempOnCommitFailureLocked()
                    return IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                } catch (_: Exception) {
                    cleanupTempOnCommitFailureLocked()
                    return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
                }

                if (onDiskSize != writtenBytes) {
                    cleanupTempOnCommitFailureLocked()
                    return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
                }

                val targetFile = File(genDir, request.assetKey.safeStorageFileName)
                val targetPresence = try {
                    fileOps.probeFileNoFollow(targetFile)
                } catch (_: Exception) {
                    cleanupTempOnCommitFailureLocked()
                    return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
                }
                if (targetPresence == FilePresence.NON_REGULAR_ENTRY) {
                    cleanupTempOnCommitFailureLocked()
                    return IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                }

                val quotaError = enforceQuotasWithinGenerationLocked(
                    genDir = genDir,
                    incomingBytes = writtenBytes,
                    excludingTargetName = targetFile.name,
                )
                if (quotaError != null) {
                    cleanupTempOnCommitFailureLocked()
                    return IntegrationResult.Failure(quotaError)
                }

                tempFile.setReadable(true, true)
                tempFile.setWritable(false, false)

                try {
                    fileOps.atomicPublishDurable(genDir, tempFile, targetFile)
                } catch (_: Exception) {
                    cleanupTempOnCommitFailureLocked()
                    return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
                }

                releaseInFlightLocked()
                finished = true
                return IntegrationResult.Success(
                    PublishedMediaEntry(
                        epoch = request.epoch,
                        generation = request.generation,
                        assetKey = request.assetKey,
                        actualLength = writtenBytes,
                        detectedMagic = detectedMagic,
                        declaredContentType = request.declaredContentType,
                    ),
                )
            } finally {
                cacheLock.unlock()
            }
        }

        override fun abort() = synchronized(sinkLock) {
            abortLocked()
        }

        private fun abortLocked() {
            if (finished) return
            finished = true
            try {
                channel?.close()
            } catch (_: Exception) {
                // Best-effort close.
            } finally {
                channel = null
            }
            cacheLock.lock()
            try {
                fileOps.deleteBestEffortNoFollow(tempFile)
                releaseInFlightLocked()
            } finally {
                cacheLock.unlock()
            }
        }

        private fun cleanupTempOnCommitFailureLocked() {
            finished = true
            fileOps.deleteBestEffortNoFollow(tempFile)
            releaseInFlightLocked()
        }

        private fun releaseInFlightLocked() {
            activeTempFileNames.remove(tempFileName)
            inFlightBytes = (inFlightBytes - reservedInFlightBytes).coerceAtLeast(0L)
            reservedInFlightBytes = 0L
        }
    }

    private fun checkActiveEpoch(
        expectedEpoch: LifecycleEpoch,
        expectedGeneration: AccountGeneration,
    ): IntegrationErrorCode? {
        val snap = livenessOracle.currentSnapshot()
        if (snap.state != LifecycleGateState.ACTIVE_SESSION) {
            return IntegrationErrorCode.STALE_EPOCH
        }
        if (snap.epoch != expectedEpoch) {
            return IntegrationErrorCode.STALE_EPOCH
        }
        if (snap.activeGeneration != expectedGeneration) {
            return IntegrationErrorCode.GENERATION_MISMATCH
        }
        return null
    }

    private fun verifyActiveEpochLocked(
        expectedEpoch: LifecycleEpoch,
        expectedGeneration: AccountGeneration,
    ): IntegrationErrorCode? = checkActiveEpoch(expectedEpoch, expectedGeneration)

    private fun ensureSafeGenerationDirLocked(genDir: File): IntegrationErrorCode? {
        return try {
            when (fileOps.probeDirectoryNoFollow(cacheRootDir)) {
                DirPresence.NON_DIRECTORY ->
                    return IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
                DirPresence.ABSENT, DirPresence.DIRECTORY -> Unit
            }
            when (fileOps.probeDirectoryNoFollow(genDir)) {
                DirPresence.NON_DIRECTORY ->
                    return IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
                DirPresence.ABSENT, DirPresence.DIRECTORY -> Unit
            }
            fileOps.ensureDirectoryNoFollow(genDir)
            null
        } catch (_: SymlinkOrNonRegularException) {
            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
        } catch (_: Exception) {
            IntegrationErrorCode.IO_FAILED
        }
    }

    private fun enforceQuotasWithinGenerationLocked(
        genDir: File,
        incomingBytes: Long,
        excludingTargetName: String,
    ): IntegrationErrorCode? {
        if (incomingBytes > quota.maxGenerationTotalBytes ||
            incomingBytes > quota.maxTotalCacheBytes
        ) {
            return IntegrationErrorCode.QUOTA_EXCEEDED
        }
        return try {
            val committedInGen = ArrayList<CommittedEntryMeta>()
            for (path in fileOps.listEntriesNoFollow(genDir)) {
                val name = path.fileName?.toString() ?: continue
                if (!name.endsWith(TrustedMediaAssetKey.COMMITTED_SUFFIX)) continue
                if (name == excludingTargetName) continue
                val attrs = Files.readAttributes(
                    path,
                    BasicFileAttributes::class.java,
                    LinkOption.NOFOLLOW_LINKS,
                )
                if (!attrs.isRegularFile) {
                    return IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
                }
                committedInGen.add(
                    CommittedEntryMeta(
                        file = path.toFile(),
                        sizeBytes = attrs.size(),
                        lastModifiedMillis = attrs.lastModifiedTime().toMillis(),
                    ),
                )
            }
            committedInGen.sortBy { it.lastModifiedMillis }

            var genBytes = committedInGen.sumOf { it.sizeBytes }
            var genCount = committedInGen.size
            val otherGenBytes = computeOtherGenerationsBytesLocked(genDir.name)

            var idx = 0
            while (genBytes + incomingBytes > quota.maxGenerationTotalBytes ||
                genCount + 1 > quota.maxGenerationFileCount ||
                otherGenBytes + genBytes + incomingBytes > quota.maxTotalCacheBytes
            ) {
                if (idx >= committedInGen.size) {
                    return IntegrationErrorCode.QUOTA_EXCEEDED
                }
                val victim = committedInGen[idx++]
                try {
                    fileOps.deleteEntryNoFollowDurable(genDir, victim.file)
                } catch (_: Exception) {
                    return IntegrationErrorCode.QUOTA_EXCEEDED
                }
                genBytes -= victim.sizeBytes
                genCount -= 1
            }
            null
        } catch (_: SymlinkOrNonRegularException) {
            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
        } catch (_: Exception) {
            IntegrationErrorCode.QUOTA_EXCEEDED
        }
    }

    private fun computeOtherGenerationsBytesLocked(activeGenDirName: String): Long {
        if (fileOps.probeDirectoryNoFollow(cacheRootDir) != DirPresence.DIRECTORY) return 0L
        var total = 0L
        for (entryPath in fileOps.listEntriesNoFollow(cacheRootDir)) {
            val name = entryPath.fileName?.toString() ?: continue
            if (name == activeGenDirName) continue
            val attrs = Files.readAttributes(
                entryPath,
                BasicFileAttributes::class.java,
                LinkOption.NOFOLLOW_LINKS,
            )
            if (attrs.isSymbolicLink) continue
            if (attrs.isRegularFile) {
                total += attrs.size()
            } else if (attrs.isDirectory) {
                for (child in fileOps.listEntriesNoFollow(entryPath.toFile())) {
                    val childAttrs = Files.readAttributes(
                        child,
                        BasicFileAttributes::class.java,
                        LinkOption.NOFOLLOW_LINKS,
                    )
                    if (childAttrs.isRegularFile) {
                        total += childAttrs.size()
                    }
                }
            }
        }
        return total
    }

    @Throws(IOException::class)
    private fun deleteRecursivelyNoFollowLocked(parentDir: File, entry: File) {
        val path = entry.toPath()
        val attrs = try {
            Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        } catch (_: NoSuchFileException) {
            return
        }
        if (attrs.isSymbolicLink || !attrs.isDirectory) {
            fileOps.deleteEntryNoFollowDurable(parentDir, entry)
            return
        }
        for (child in fileOps.listEntriesNoFollow(entry)) {
            deleteRecursivelyNoFollowLocked(entry, child.toFile())
        }
        fileOps.deleteEntryNoFollowDurable(parentDir, entry)
    }

    private fun generationDir(generation: AccountGeneration): File =
        File(cacheRootDir, generationDirName(generation))

    private fun generationDirName(generation: AccountGeneration): String =
        "$GEN_DIR_PREFIX${generation.value}"

    private class CommittedEntryMeta(
        val file: File,
        val sizeBytes: Long,
        val lastModifiedMillis: Long,
    )

    companion object {
        internal const val ROOT_SUBDIR: String = "acloudroid_private_media_cache"
        internal const val GEN_DIR_PREFIX: String = "gen_"
        internal const val TEMP_PREFIX: String = ".tmp."
        internal const val TEMP_SUFFIX: String = ".part"

        /**
         * Creates a private, no-backup, generation-scoped media cache rooted in
         * `context.applicationContext.noBackupFilesDir`.
         */
        fun create(
            context: Context,
            livenessOracle: EpochLivenessOracle,
            storeScope: String = AndroidKeystoreSessionStore.DEFAULT_SCOPE,
            quota: MediaQuotaConfig = MediaQuotaConfig(),
        ): GenerationScopedMediaCache {
            require(AndroidKeystoreSessionStore.isValidStoreScope(storeScope)) {
                "Invalid storeScope identifier"
            }
            val appContext = context.applicationContext ?: context
            val noBackupRoot = appContext.noBackupFilesDir
                ?: throw IllegalStateException("Android noBackupFilesDir is unavailable")
            val cacheRoot = File(File(noBackupRoot, ROOT_SUBDIR), storeScope)
            return GenerationScopedMediaCache(
                namespaceId = "private-media-cache:$storeScope",
                cacheRootDir = cacheRoot,
                livenessOracle = livenessOracle,
                quota = quota,
                fileOps = PosixMediaCacheFileOps(),
            )
        }
    }
}
