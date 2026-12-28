package app.acloudroid.suite.securestorage.integration

import android.content.Context
import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.DirPresence
import app.acloudroid.suite.securestorage.FilePresence
import app.acloudroid.suite.securestorage.PosixFileStorageOps
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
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
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock

/**
 * Single-assignment fail-closed [EpochLivenessOracle] holder to break construction-time cycles
 * between [ColdStartSessionCoordinator] and [GenerationScopedMediaCache].
 *
 * Until [bind] is called once, [currentSnapshot] always reports [LifecycleGateState.CLOSED_COLD_START]
 * with no active generation (fail-closed). When bound to a [ColdStartSessionCoordinator], also
 * exposes the coordinator's [ScopeAuthorityLease] so cache operations share the exact same
 * [OwnerIncarnation] and [CanonicalScopeAuthority.scopeLock].
 */
class SingleBindLivenessOracle : EpochLivenessOracle {
    private val ref = AtomicReference<EpochLivenessOracle?>(null)

    fun bind(oracle: EpochLivenessOracle): Boolean = ref.compareAndSet(null, oracle)

    internal fun authorityLeaseOrNull(): ScopeAuthorityLease? =
        (ref.get() as? ColdStartSessionCoordinator)?.scopeAuthorityLease()

    override fun currentSnapshot(): LifecycleGateSnapshot =
        ref.get()?.currentSnapshot() ?: CLOSED_FALLBACK

    companion object {
        private val CLOSED_FALLBACK = LifecycleGateSnapshot(
            state = LifecycleGateState.CLOSED_COLD_START,
            epoch = LifecycleEpoch(0L),
            activeGeneration = null,
            ownerIncarnation = OwnerIncarnation(1L),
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
        } catch (_: Throwable) {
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
 * Unique reservation key binding a single sink or staging lease to its exact owner incarnation,
 * lifecycle epoch, account generation, and monotonic sink identifier.
 */
private data class ReservationKey(
    val ownerIncarnation: OwnerIncarnation,
    val epoch: LifecycleEpoch,
    val generation: AccountGeneration,
    val sinkId: Long,
)

private class SinkReservation(
    val key: ReservationKey,
    val tempFile: File,
    val tempFileName: String,
    var reservedBytes: Long,
    var channel: FileChannel?,
)

/**
 * Private, no-backup, generation-scoped media cache with:
 * - Non-reusable [OwnerIncarnation] authority and shared [CanonicalScopeAuthority.scopeLock]
 *   across owner incarnations (strict lock order: `lifecycleLock -> scopeLock -> cacheLock`).
 * - Unique per-sink/lease [ReservationKey] quota registry (stale aborts/closes never corrupt a
 *   newer session's quota; old descriptors are closed immediately on logout/drain).
 * - Unified [BoundedMediaSink] AND trusted [TrustedMediaStagingLease] (for Rust `StagedFile`)
 *   sharing one generation-isolated namespace, quota budget, `NOFOLLOW_LINKS`, and validation.
 * - Lock-free `consumer` invocation in [readVerifiedChunks] with magic validation BEFORE any
 *   bytes are delivered to the consumer.
 *
 * Strictly forbids SAF/export APIs, native FD exposure, UI-supplied paths, and cloud mutations.
 */
class GenerationScopedMediaCache internal constructor(
    override val namespaceId: String,
    private val cacheRootDir: File,
    private val livenessOracle: EpochLivenessOracle,
    private val quota: MediaQuotaConfig = MediaQuotaConfig(),
    private val fileOps: MediaCacheFileOps = PosixMediaCacheFileOps(),
) : PrivateCacheNamespaceCleaner, MediaPresentationReader {

    private val cacheLock = ReentrantLock()
    private val readerDrainLock = ReentrantLock()
    private val readersDrained = readerDrainLock.newCondition()
    private var activeReaderCount: Int = 0
    private val activeReaderStreams = HashSet<InputStream>()

    private val sinkIdGenerator = AtomicLong(1L)
    private val activeReservations = HashMap<ReservationKey, SinkReservation>()

    @Volatile
    private var cacheRevoked: Boolean = false

    // Fallback standalone authority when constructed without ColdStartSessionCoordinator (unit tests).
    private val fallbackAuthorityLease: ScopeAuthorityLease by lazy {
        val key = SingleOwnerScopeRegistry.canonicalScopeKey(cacheRootDir, namespaceId)
        val incarnation = SingleOwnerScopeRegistry.nextIncarnation()
        val authority = SingleOwnerScopeRegistry.authorityFor(key)
        authority.scopeLock.lock()
        try {
            authority.activeIncarnationId = incarnation.value
            ScopeAuthorityLease(key, authority, incarnation, Any())
        } finally {
            authority.scopeLock.unlock()
        }
    }

    private fun resolveAuthorityLease(): ScopeAuthorityLease {
        val fromOracle = when (livenessOracle) {
            is ColdStartSessionCoordinator -> livenessOracle.scopeAuthorityLease()
            is SingleBindLivenessOracle -> livenessOracle.authorityLeaseOrNull()
            else -> null
        }
        return fromOracle ?: fallbackAuthorityLease
    }

    private fun <T> withScopeAndCacheLock(block: (ScopeAuthorityLease) -> T): T {
        val lease = resolveAuthorityLease()
        lease.authority.scopeLock.lock()
        try {
            cacheLock.lock()
            try {
                return block(lease)
            } finally {
                cacheLock.unlock()
            }
        } finally {
            lease.authority.scopeLock.unlock()
        }
    }

    private fun isAuthorityValid(lease: ScopeAuthorityLease): Boolean =
        !cacheRevoked && lease.isAuthoritative()

    /**
     * Revokes this cache instance's authority, closes all open staging file descriptors and
     * active reader streams, clears this incarnation's reservations, and waits for any active
     * lock-free reader callbacks to finish BEFORE ownership is transferred to a new owner.
     */
    override fun revokeAuthorityAndDrain() {
        cacheRevoked = true
        withScopeAndCacheLock { lease ->
            closeAllActiveSinkChannelsLocked()
            activeReservations.clear()
            if (lease === fallbackAuthorityLease) {
                lease.revokeLocked()
            }
        }
        // Close any active reader streams and wait boundedly for lock-free callbacks to exit.
        readerDrainLock.lock()
        try {
            for (stream in activeReaderStreams) {
                try {
                    stream.close()
                } catch (_: Throwable) {
                    // Best-effort interrupt of blocked reader.
                }
            }
            var remainingNanos = TimeUnit.SECONDS.toNanos(2L)
            while (activeReaderCount > 0 && remainingNanos > 0L) {
                try {
                    remainingNanos = readersDrained.awaitNanos(remainingNanos)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        } finally {
            readerDrainLock.unlock()
        }
    }

    /**
     * Opens a bounded, owner-, epoch-, and generation-scoped [BoundedMediaSink] for streaming
     * chunks into `cacheRootDir/gen_<generation>/`.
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

        return withScopeAndCacheLock { lease ->
            val epochCheck = verifyAuthorityAndActiveEpochLocked(
                lease = lease,
                expectedEpoch = request.epoch,
                expectedGeneration = request.generation,
            )
            if (epochCheck != null) return@withScopeAndCacheLock IntegrationResult.Failure(epochCheck)

            val genDir = generationDir(request.generation)
            val dirCheck = ensureSafeGenerationDirLocked(genDir)
            if (dirCheck != null) return@withScopeAndCacheLock IntegrationResult.Failure(dirCheck)

            val tempFileName = "$TEMP_PREFIX${UUID.randomUUID()}$TEMP_SUFFIX"
            val tempFile = File(genDir, tempFileName)
            val channel = try {
                fileOps.openNewStagingChannel(tempFile)
            } catch (_: SymlinkOrNonRegularException) {
                return@withScopeAndCacheLock IntegrationResult.Failure(
                    IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                )
            } catch (_: Throwable) {
                return@withScopeAndCacheLock IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }

            val resKey = ReservationKey(
                ownerIncarnation = lease.incarnation,
                epoch = request.epoch,
                generation = request.generation,
                sinkId = sinkIdGenerator.getAndIncrement(),
            )
            val reservation = SinkReservation(
                key = resKey,
                tempFile = tempFile,
                tempFileName = tempFileName,
                reservedBytes = 0L,
                channel = channel,
            )
            activeReservations[resKey] = reservation

            IntegrationResult.Success(
                GenerationBoundedSink(
                    request = request,
                    reservationKey = resKey,
                    genDir = genDir,
                    tempFile = tempFile,
                    channel = channel,
                    maxEntryBytes = maxEntryBytes,
                ),
            )
        }
    }

    /**
     * Acquires a trusted, owner-, epoch-, and generation-bound [TrustedMediaStagingLease] for
     * Rust `BoundedMediaDestination::StagedFile`.
     *
     * Never accepts caller-supplied paths; allocates trusted staging/final paths strictly inside
     * `noBackupFilesDir/.../gen_<generation>/`, reserves quota under a unique [ReservationKey],
     * and validates `NOFOLLOW_LINKS`, actual length, and 64-byte magic/type header at publish
     * time without buffering full originals in memory.
     */
    fun acquireStagingLease(
        request: MediaStagingLeaseRequest,
    ): IntegrationResult<TrustedMediaStagingLease> {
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
        val reserveBytes = request.expectedLength ?: maxEntryBytes

        return withScopeAndCacheLock { lease ->
            val epochCheck = verifyAuthorityAndActiveEpochLocked(
                lease = lease,
                expectedEpoch = request.epoch,
                expectedGeneration = request.generation,
            )
            if (epochCheck != null) return@withScopeAndCacheLock IntegrationResult.Failure(epochCheck)

            // Enforce total staged budget before issuing lease.
            if (totalActiveReservedBytesLocked() + reserveBytes > quota.maxTotalCacheBytes) {
                return@withScopeAndCacheLock IntegrationResult.Failure(
                    IntegrationErrorCode.QUOTA_EXCEEDED,
                )
            }

            val genDir = generationDir(request.generation)
            val dirCheck = ensureSafeGenerationDirLocked(genDir)
            if (dirCheck != null) return@withScopeAndCacheLock IntegrationResult.Failure(dirCheck)

            val tempFileName = "$TEMP_PREFIX${UUID.randomUUID()}$TEMP_SUFFIX"
            val tempFile = File(genDir, tempFileName)
            val targetFile = File(genDir, request.assetKey.safeStorageFileName)

            val resKey = ReservationKey(
                ownerIncarnation = lease.incarnation,
                epoch = request.epoch,
                generation = request.generation,
                sinkId = sinkIdGenerator.getAndIncrement(),
            )
            activeReservations[resKey] = SinkReservation(
                key = resKey,
                tempFile = tempFile,
                tempFileName = tempFileName,
                reservedBytes = reserveBytes,
                channel = null,
            )

            IntegrationResult.Success(
                GenerationStagingLease(
                    request = request,
                    reservationKey = resKey,
                    genDir = genDir,
                    tempFile = tempFile,
                    targetFile = targetFile,
                    maxEntryBytes = maxEntryBytes,
                ),
            )
        }
    }

    /**
     * Sweeps orphan `.tmp.*.part` staging files in the active generation (excluding currently
     * registered active reservations) and removes any stale `gen_*` directories.
     */
    fun sweepOrphans(
        expectedEpoch: LifecycleEpoch,
        expectedGeneration: AccountGeneration,
    ): IntegrationResult<Int> {
        return withScopeAndCacheLock { lease ->
            val epochCheck = verifyAuthorityAndActiveEpochLocked(
                lease = lease,
                expectedEpoch = expectedEpoch,
                expectedGeneration = expectedGeneration,
            )
            if (epochCheck != null) return@withScopeAndCacheLock IntegrationResult.Failure(epochCheck)

            try {
                when (fileOps.probeDirectoryNoFollow(cacheRootDir)) {
                    DirPresence.ABSENT -> return@withScopeAndCacheLock IntegrationResult.Success(0)
                    DirPresence.NON_DIRECTORY ->
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    DirPresence.DIRECTORY -> Unit
                }

                val activeNames = activeReservations.values.mapTo(HashSet()) { it.tempFileName }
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
                                !activeNames.contains(childName)
                            ) {
                                fileOps.deleteEntryNoFollowDurable(entryFile, childPath.toFile())
                                removed += 1
                            }
                        }
                    } else {
                        deleteRecursivelyNoFollowLocked(cacheRootDir, entryFile)
                        removed += 1
                    }
                }
                IntegrationResult.Success(removed)
            } catch (_: SymlinkOrNonRegularException) {
                IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED)
            } catch (_: Throwable) {
                IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }
        }
    }

    /**
     * Durably deletes all private cache namespaces ONLY if this cache still holds valid owner
     * authority. A closed/revoked owner incarnation can NEVER delete a newer owner's files.
     */
    override fun deleteAllNamespacesDurable(): IntegrationResult<Unit> {
        return withScopeAndCacheLock { lease ->
            if (!isAuthorityValid(lease)) {
                return@withScopeAndCacheLock IntegrationResult.Failure(
                    IntegrationErrorCode.OWNER_CONFLICT,
                )
            }

            // Close all open staging descriptors and clear this incarnation's reservations.
            closeAllActiveSinkChannelsLocked()
            activeReservations.clear()

            try {
                when (fileOps.probeDirectoryNoFollow(cacheRootDir)) {
                    DirPresence.ABSENT -> return@withScopeAndCacheLock IntegrationResult.Success(Unit)
                    DirPresence.NON_DIRECTORY ->
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    DirPresence.DIRECTORY -> Unit
                }

                for (entryPath in fileOps.listEntriesNoFollow(cacheRootDir)) {
                    deleteRecursivelyNoFollowLocked(cacheRootDir, entryPath.toFile())
                }
                fileOps.fsyncDirectoryNoFollow(cacheRootDir)

                if (fileOps.listEntriesNoFollow(cacheRootDir).isNotEmpty()) {
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.CLEANUP_FAILED,
                    )
                }
                IntegrationResult.Success(Unit)
            } catch (_: SymlinkOrNonRegularException) {
                IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED)
            } catch (_: Throwable) {
                IntegrationResult.Failure(IntegrationErrorCode.CLEANUP_FAILED)
            }
        }
    }

    override fun hasAnyArtifacts(): IntegrationResult<Boolean> {
        return withScopeAndCacheLock { lease ->
            if (!isAuthorityValid(lease)) {
                return@withScopeAndCacheLock IntegrationResult.Failure(
                    IntegrationErrorCode.OWNER_CONFLICT,
                )
            }
            try {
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
            } catch (_: Throwable) {
                IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }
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

    /**
     * Epoch- and owner-incarnation-fenced presentation reader that:
     * 1. Validates owner authority, incarnation, epoch, generation, `NOFOLLOW_LINKS`, disk size,
     *    and leading magic signature BEFORE delivering a single byte to [consumer].
     * 2. Releases `cacheLock` and `scopeLock` BEFORE invoking [consumer] (preventing any
     *    `cacheLock -> lifecycleLock` lock-order inversion / deadlock).
     * 3. Re-verifies owner authority and epoch on every chunk and after EOF to prevent stale UI
     *    publication.
     */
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

        // Phase 1: Under scopeLock -> cacheLock, verify authority/incarnation/epoch/NOFOLLOW/size,
        // open InputStream, read & validate leading magic signature BEFORE delivering any bytes.
        var openedStream: InputStream? = null
        var leaseRef: ScopeAuthorityLease? = null
        var initialChunk = ByteArray(0)
        var initialLen = 0

        val openError: IntegrationErrorCode? = withScopeAndCacheLock { lease ->
            leaseRef = lease
            val authErr = verifyAuthorityAndActiveEpochLocked(lease, expectedEpoch, entry.generation)
            if (authErr != null) return@withScopeAndCacheLock authErr
            if (entry.ownerIncarnation != lease.incarnation) {
                return@withScopeAndCacheLock IntegrationErrorCode.OWNER_CONFLICT
            }

            val genDir = generationDir(entry.generation)
            val targetFile = File(genDir, entry.assetKey.safeStorageFileName)
            try {
                when (fileOps.probeDirectoryNoFollow(cacheRootDir)) {
                    DirPresence.ABSENT -> return@withScopeAndCacheLock IntegrationErrorCode.IO_FAILED
                    DirPresence.NON_DIRECTORY ->
                        return@withScopeAndCacheLock IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
                    DirPresence.DIRECTORY -> Unit
                }
                when (fileOps.probeDirectoryNoFollow(genDir)) {
                    DirPresence.ABSENT -> return@withScopeAndCacheLock IntegrationErrorCode.IO_FAILED
                    DirPresence.NON_DIRECTORY ->
                        return@withScopeAndCacheLock IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
                    DirPresence.DIRECTORY -> Unit
                }
                when (fileOps.probeFileNoFollow(targetFile)) {
                    FilePresence.ABSENT -> return@withScopeAndCacheLock IntegrationErrorCode.IO_FAILED
                    FilePresence.NON_REGULAR_ENTRY ->
                        return@withScopeAndCacheLock IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
                    FilePresence.REGULAR_FILE -> Unit
                }

                val diskSize = fileOps.regularFileSizeNoFollow(targetFile)
                if (diskSize != entry.actualLength) {
                    return@withScopeAndCacheLock IntegrationErrorCode.CONTENT_VALIDATION_FAILED
                }

                val stream = Files.newInputStream(
                    targetFile.toPath(),
                    StandardOpenOption.READ,
                    LinkOption.NOFOLLOW_LINKS,
                )
                try {
                    // Read enough leading bytes to verify magic signature BEFORE any consumer call.
                    val probeTarget = minOf(
                        maxOf(chunkSize, MediaContentValidator.MAGIC_PROBE_BYTES).toLong(),
                        entry.actualLength,
                    ).toInt()
                    val firstBuf = ByteArray(probeTarget)
                    var filled = 0
                    val minHeader = minOf(MediaContentValidator.MAGIC_PROBE_BYTES.toLong(), entry.actualLength).toInt()
                    while (filled < minHeader) {
                        val n = stream.read(firstBuf, filled, probeTarget - filled)
                        if (n < 0) break
                        if (n > 0) filled += n
                    }
                    if (filled < minHeader ||
                        MediaContentValidator.isHtmlOrXmlErrorPayload(firstBuf, filled) ||
                        MediaContentValidator.detectMagic(firstBuf, filled) != entry.detectedMagic
                    ) {
                        stream.close()
                        return@withScopeAndCacheLock IntegrationErrorCode.CONTENT_VALIDATION_FAILED
                    }

                    readerDrainLock.lock()
                    try {
                        if (cacheRevoked || !lease.isAuthoritative()) {
                            stream.close()
                            return@withScopeAndCacheLock IntegrationErrorCode.OWNER_CONFLICT
                        }
                        activeReaderCount += 1
                        activeReaderStreams.add(stream)
                    } finally {
                        readerDrainLock.unlock()
                    }
                    openedStream = stream
                    initialChunk = firstBuf
                    initialLen = filled
                    null
                } catch (e: Throwable) {
                    try {
                        stream.close()
                    } catch (_: Throwable) {
                        // Best-effort close.
                    }
                    throw e
                }
            } catch (_: SymlinkOrNonRegularException) {
                IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
            } catch (_: Throwable) {
                IntegrationErrorCode.IO_FAILED
            }
        }

        if (openError != null) {
            return IntegrationResult.Failure(openError)
        }

        // Phase 2: Stream validated chunks WITHOUT holding scopeLock or cacheLock!
        val stream = openedStream ?: return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
        val lease = leaseRef ?: return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
        try {
            var totalRead = initialLen.toLong()
            // Deliver initial validated bytes in chunks of at most chunkSize.
            var offset = 0
            while (offset < initialLen) {
                val liveErr = checkAuthorityAndActiveEpochLockFree(lease, expectedEpoch, entry.generation)
                if (liveErr != null) return IntegrationResult.Failure(liveErr)

                val toDeliver = minOf(chunkSize, initialLen - offset)
                val slice = if (offset == 0 && toDeliver == initialChunk.size) {
                    initialChunk
                } else {
                    initialChunk.copyOfRange(offset, offset + toDeliver)
                }
                consumer(slice, toDeliver)
                offset += toDeliver
            }

            val buffer = ByteArray(chunkSize)
            while (true) {
                val liveErr = checkAuthorityAndActiveEpochLockFree(lease, expectedEpoch, entry.generation)
                if (liveErr != null) return IntegrationResult.Failure(liveErr)

                val n = stream.read(buffer)
                if (n < 0) break
                if (n == 0) continue

                totalRead += n.toLong()
                if (totalRead > entry.actualLength) {
                    return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
                }

                val preDeliverErr = checkAuthorityAndActiveEpochLockFree(lease, expectedEpoch, entry.generation)
                if (preDeliverErr != null) return IntegrationResult.Failure(preDeliverErr)
                consumer(buffer, n)
            }

            if (totalRead != entry.actualLength) {
                return IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED)
            }
            val finalErr = checkAuthorityAndActiveEpochLockFree(lease, expectedEpoch, entry.generation)
            if (finalErr != null) return IntegrationResult.Failure(finalErr)

            return IntegrationResult.Success(totalRead)
        } catch (_: Throwable) {
            val liveErr = checkAuthorityAndActiveEpochLockFree(lease, expectedEpoch, entry.generation)
            return IntegrationResult.Failure(liveErr ?: IntegrationErrorCode.IO_FAILED)
        } finally {
            try {
                stream.close()
            } catch (_: Throwable) {
                // Best-effort close.
            }
            readerDrainLock.lock()
            try {
                activeReaderStreams.remove(stream)
                activeReaderCount = (activeReaderCount - 1).coerceAtLeast(0)
                if (activeReaderCount == 0) {
                    readersDrained.signalAll()
                }
            } finally {
                readerDrainLock.unlock()
            }
        }
    }

    internal fun committedFileCountForGeneration(generation: AccountGeneration): Int {
        return withScopeAndCacheLock {
            try {
                val genDir = generationDir(generation)
                if (fileOps.probeDirectoryNoFollow(genDir) != DirPresence.DIRECTORY) return@withScopeAndCacheLock 0
                fileOps.listEntriesNoFollow(genDir).count { path ->
                    val name = path.fileName?.toString() ?: ""
                    name.endsWith(TrustedMediaAssetKey.COMMITTED_SUFFIX)
                }
            } catch (_: Throwable) {
                0
            }
        }
    }

    internal fun totalActiveReservedBytesForTest(): Long =
        withScopeAndCacheLock { totalActiveReservedBytesLocked() }

    internal fun currentOwnerIncarnationForTest(): OwnerIncarnation =
        resolveAuthorityLease().incarnation

    private inner class GenerationBoundedSink(
        private val request: MediaWriteRequest,
        private val reservationKey: ReservationKey,
        private val genDir: File,
        private val tempFile: File,
        private var channel: FileChannel?,
        private val maxEntryBytes: Long,
    ) : BoundedMediaSink {

        private val sinkLock = Any()
        private val headerProbe = ByteArray(MediaContentValidator.MAGIC_PROBE_BYTES)
        private var headerProbeLen: Int = 0
        private var writtenBytes: Long = 0L
        private var finished: Boolean = false

        override fun writeChunk(chunk: ByteArray): IntegrationResult<Unit> = synchronized(sinkLock) {
            if (finished) {
                return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
            }
            if (chunk.size > quota.maxChunkBytes) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.CHUNK_LIMIT_EXCEEDED)
            }
            if (chunk.isEmpty()) {
                val err = withScopeAndCacheLock { lease ->
                    verifyAuthorityAndActiveEpochLocked(lease, request.epoch, request.generation)
                        ?: if (!activeReservations.containsKey(reservationKey)) {
                            IntegrationErrorCode.STALE_EPOCH
                        } else {
                            null
                        }
                }
                if (err != null) {
                    abortLocked()
                    return IntegrationResult.Failure(err)
                }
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

            // Atomically verify authority, registration, and total staged+committed quota budget.
            val reserveError: IntegrationErrorCode? = withScopeAndCacheLock { lease ->
                val authErr = verifyAuthorityAndActiveEpochLocked(
                    lease = lease,
                    expectedEpoch = request.epoch,
                    expectedGeneration = request.generation,
                )
                if (authErr != null) return@withScopeAndCacheLock authErr

                val res = activeReservations[reservationKey]
                    ?: return@withScopeAndCacheLock IntegrationErrorCode.STALE_EPOCH

                val totalReserved = totalActiveReservedBytesLocked()
                val untrackedStagedOnDisk = computeUntrackedStagedBytesOnDiskLocked()
                if (totalReserved + untrackedStagedOnDisk + chunk.size.toLong() > quota.maxTotalCacheBytes) {
                    return@withScopeAndCacheLock IntegrationErrorCode.QUOTA_EXCEEDED
                }
                res.reservedBytes += chunk.size.toLong()
                null
            }
            if (reserveError != null) {
                abortLocked()
                return IntegrationResult.Failure(reserveError)
            }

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
            if (ch == null || !ch.isOpen) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }

            try {
                val buf = ByteBuffer.wrap(chunk)
                while (buf.hasRemaining()) {
                    ch.write(buf)
                }
                writtenBytes = nextTotal
            } catch (_: Throwable) {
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
            if (ch == null || !ch.isOpen) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
            }

            try {
                ch.force(true)
                ch.close()
                channel = null
            } catch (_: Throwable) {
                abortLocked()
                return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
            }

            return withScopeAndCacheLock { lease ->
                val authErr = verifyAuthorityAndActiveEpochLocked(
                    lease = lease,
                    expectedEpoch = request.epoch,
                    expectedGeneration = request.generation,
                )
                if (authErr != null) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = false)
                    return@withScopeAndCacheLock IntegrationResult.Failure(authErr)
                }
                if (!activeReservations.containsKey(reservationKey)) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = false)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.STALE_EPOCH,
                    )
                }

                if (fileOps.probeDirectoryNoFollow(cacheRootDir) != DirPresence.DIRECTORY ||
                    fileOps.probeDirectoryNoFollow(genDir) != DirPresence.DIRECTORY
                ) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                }

                val onDiskSize = try {
                    fileOps.regularFileSizeNoFollow(tempFile)
                } catch (_: SymlinkOrNonRegularException) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                } catch (_: Throwable) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.IO_FAILED,
                    )
                }

                if (onDiskSize != writtenBytes) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                    )
                }

                val targetFile = File(genDir, request.assetKey.safeStorageFileName)
                val targetPresence = try {
                    fileOps.probeFileNoFollow(targetFile)
                } catch (_: Throwable) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.IO_FAILED,
                    )
                }
                if (targetPresence == FilePresence.NON_REGULAR_ENTRY) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                }

                val otherActiveStagedBytes = totalActiveReservedBytesLocked(excluding = reservationKey)
                val quotaError = enforceQuotasWithinGenerationLocked(
                    genDir = genDir,
                    incomingBytes = writtenBytes,
                    otherActiveStagedBytes = otherActiveStagedBytes,
                    excludingTargetName = targetFile.name,
                )
                if (quotaError != null) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(quotaError)
                }

                tempFile.setReadable(true, true)
                tempFile.setWritable(false, false)

                try {
                    fileOps.atomicPublishDurable(genDir, tempFile, targetFile)
                } catch (_: Throwable) {
                    cleanupOwnReservationOnFailureLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.IO_FAILED,
                    )
                }

                activeReservations.remove(reservationKey)
                finished = true
                IntegrationResult.Success(
                    PublishedMediaEntry(
                        epoch = request.epoch,
                        generation = request.generation,
                        assetKey = request.assetKey,
                        actualLength = writtenBytes,
                        detectedMagic = detectedMagic,
                        declaredContentType = request.declaredContentType,
                        ownerIncarnation = lease.incarnation,
                    ),
                )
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
            } catch (_: Throwable) {
                // Best-effort close.
            } finally {
                channel = null
            }
            withScopeAndCacheLock { lease ->
                // Idempotent release ONLY of our own registered reservation; never touch
                // another owner's or newer session's files or quota!
                val removed = activeReservations.remove(reservationKey)
                if (removed != null && isAuthorityValid(lease)) {
                    fileOps.deleteBestEffortNoFollow(tempFile)
                }
            }
        }

        private fun cleanupOwnReservationOnFailureLocked(deleteTemp: Boolean) {
            finished = true
            val removed = activeReservations.remove(reservationKey)
            if (deleteTemp && removed != null) {
                fileOps.deleteBestEffortNoFollow(tempFile)
            }
        }
    }

    private inner class GenerationStagingLease(
        private val request: MediaStagingLeaseRequest,
        private val reservationKey: ReservationKey,
        private val genDir: File,
        private val tempFile: File,
        private val targetFile: File,
        private val maxEntryBytes: Long,
    ) : TrustedMediaStagingLease {

        private val leaseLock = Any()
        private var finished: Boolean = false

        override val paths: TrustedStagedPaths = TrustedStagedPaths(
            tempPath = tempFile.toPath(),
            finalPath = targetFile.toPath(),
        )

        override fun validateAndPublish(
            publishUnderRustPermit: ((Path, Path) -> Boolean)?,
        ): IntegrationResult<PublishedMediaEntry> = synchronized(leaseLock) {
            if (finished) {
                return IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
            }

            return withScopeAndCacheLock { lease ->
                val authErr = verifyAuthorityAndActiveEpochLocked(
                    lease = lease,
                    expectedEpoch = request.epoch,
                    expectedGeneration = request.generation,
                )
                if (authErr != null) {
                    finishAndReleaseLocked(deleteTemp = false)
                    return@withScopeAndCacheLock IntegrationResult.Failure(authErr)
                }
                if (!activeReservations.containsKey(reservationKey)) {
                    finishAndReleaseLocked(deleteTemp = false)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.STALE_EPOCH,
                    )
                }

                if (fileOps.probeDirectoryNoFollow(cacheRootDir) != DirPresence.DIRECTORY ||
                    fileOps.probeDirectoryNoFollow(genDir) != DirPresence.DIRECTORY
                ) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                }

                val actualSize = try {
                    fileOps.regularFileSizeNoFollow(tempFile)
                } catch (_: SymlinkOrNonRegularException) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                } catch (_: Throwable) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.IO_FAILED,
                    )
                }

                if (actualSize <= 0L || actualSize > maxEntryBytes) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        if (actualSize > maxEntryBytes) {
                            IntegrationErrorCode.QUOTA_EXCEEDED
                        } else {
                            IntegrationErrorCode.CONTENT_VALIDATION_FAILED
                        },
                    )
                }
                if (request.expectedLength != null && actualSize != request.expectedLength) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                    )
                }

                // Read ONLY the leading 64 bytes (zero full-file buffering of originals).
                val headerProbe = ByteArray(MediaContentValidator.MAGIC_PROBE_BYTES)
                val headerLen = try {
                    Files.newInputStream(
                        tempFile.toPath(),
                        StandardOpenOption.READ,
                        LinkOption.NOFOLLOW_LINKS,
                    ).use { input ->
                        var filled = 0
                        while (filled < headerProbe.size) {
                            val n = input.read(headerProbe, filled, headerProbe.size - filled)
                            if (n < 0) break
                            if (n > 0) filled += n
                        }
                        filled
                    }
                } catch (_: Throwable) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.IO_FAILED,
                    )
                }

                val detectedMagic = MediaContentValidator.validatePayloadHeader(
                    prefix = headerProbe,
                    length = headerLen,
                    expectedKind = request.expectedKind,
                    declaredContentType = request.declaredContentType,
                )
                if (detectedMagic == null) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                    )
                }

                val targetPresence = try {
                    fileOps.probeFileNoFollow(targetFile)
                } catch (_: Throwable) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.IO_FAILED,
                    )
                }
                if (targetPresence == FilePresence.NON_REGULAR_ENTRY) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                }

                val otherActiveStagedBytes = totalActiveReservedBytesLocked(excluding = reservationKey)
                val quotaError = enforceQuotasWithinGenerationLocked(
                    genDir = genDir,
                    incomingBytes = actualSize,
                    otherActiveStagedBytes = otherActiveStagedBytes,
                    excludingTargetName = targetFile.name,
                )
                if (quotaError != null) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(quotaError)
                }

                tempFile.setReadable(true, true)
                tempFile.setWritable(false, false)

                try {
                    if (publishUnderRustPermit != null) {
                        val ok = publishUnderRustPermit(tempFile.toPath(), targetFile.toPath())
                        if (!ok) {
                            finishAndReleaseLocked(deleteTemp = true)
                            return@withScopeAndCacheLock IntegrationResult.Failure(
                                IntegrationErrorCode.IO_FAILED,
                            )
                        }
                        fileOps.fsyncDirectoryNoFollow(genDir)
                    } else {
                        fileOps.atomicPublishDurable(genDir, tempFile, targetFile)
                    }
                    // Verify published target is a regular file with exact size.
                    val publishedSize = fileOps.regularFileSizeNoFollow(targetFile)
                    if (publishedSize != actualSize) {
                        finishAndReleaseLocked(deleteTemp = true)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                        )
                    }
                } catch (_: SymlinkOrNonRegularException) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                    )
                } catch (_: Throwable) {
                    finishAndReleaseLocked(deleteTemp = true)
                    return@withScopeAndCacheLock IntegrationResult.Failure(
                        IntegrationErrorCode.IO_FAILED,
                    )
                }

                activeReservations.remove(reservationKey)
                finished = true
                IntegrationResult.Success(
                    PublishedMediaEntry(
                        epoch = request.epoch,
                        generation = request.generation,
                        assetKey = request.assetKey,
                        actualLength = actualSize,
                        detectedMagic = detectedMagic,
                        declaredContentType = request.declaredContentType,
                        ownerIncarnation = lease.incarnation,
                    ),
                )
            }
        }

        override fun abort() = synchronized(leaseLock) {
            if (finished) return
            finished = true
            withScopeAndCacheLock { lease ->
                val removed = activeReservations.remove(reservationKey)
                if (removed != null && isAuthorityValid(lease)) {
                    fileOps.deleteBestEffortNoFollow(tempFile)
                }
            }
        }

        private fun finishAndReleaseLocked(deleteTemp: Boolean) {
            finished = true
            val removed = activeReservations.remove(reservationKey)
            if (deleteTemp && removed != null) {
                fileOps.deleteBestEffortNoFollow(tempFile)
            }
        }
    }

    private fun verifyAuthorityAndActiveEpochLocked(
        lease: ScopeAuthorityLease,
        expectedEpoch: LifecycleEpoch,
        expectedGeneration: AccountGeneration,
    ): IntegrationErrorCode? = checkAuthorityAndActiveEpochLockFree(lease, expectedEpoch, expectedGeneration)

    private fun checkAuthorityAndActiveEpochLockFree(
        lease: ScopeAuthorityLease,
        expectedEpoch: LifecycleEpoch,
        expectedGeneration: AccountGeneration,
    ): IntegrationErrorCode? {
        if (!isAuthorityValid(lease)) {
            return IntegrationErrorCode.OWNER_CONFLICT
        }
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

    private fun totalActiveReservedBytesLocked(excluding: ReservationKey? = null): Long {
        var sum = 0L
        for ((key, res) in activeReservations) {
            if (key != excluding) {
                sum += res.reservedBytes
            }
        }
        return sum
    }

    private fun closeAllActiveSinkChannelsLocked() {
        for (res in activeReservations.values) {
            try {
                res.channel?.close()
            } catch (_: Throwable) {
                // Best-effort close of open file descriptors on logout/drain.
            } finally {
                res.channel = null
            }
        }
    }

    private fun computeUntrackedStagedBytesOnDiskLocked(): Long {
        if (fileOps.probeDirectoryNoFollow(cacheRootDir) != DirPresence.DIRECTORY) return 0L
        val activeNames = activeReservations.values.mapTo(HashSet()) { it.tempFileName }
        var total = 0L
        try {
            for (entryPath in fileOps.listEntriesNoFollow(cacheRootDir)) {
                val attrs = Files.readAttributes(
                    entryPath,
                    BasicFileAttributes::class.java,
                    LinkOption.NOFOLLOW_LINKS,
                )
                if (!attrs.isDirectory || attrs.isSymbolicLink) continue
                for (child in fileOps.listEntriesNoFollow(entryPath.toFile())) {
                    val name = child.fileName?.toString() ?: continue
                    if (name.startsWith(TEMP_PREFIX) &&
                        name.endsWith(TEMP_SUFFIX) &&
                        !activeNames.contains(name)
                    ) {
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
        } catch (_: Throwable) {
            // Fallback conservatively; commit() re-checks full disk quota.
        }
        return total
    }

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
        } catch (_: Throwable) {
            IntegrationErrorCode.IO_FAILED
        }
    }

    private fun enforceQuotasWithinGenerationLocked(
        genDir: File,
        incomingBytes: Long,
        otherActiveStagedBytes: Long,
        excludingTargetName: String,
    ): IntegrationErrorCode? {
        if (incomingBytes > quota.maxGenerationTotalBytes ||
            incomingBytes + otherActiveStagedBytes > quota.maxTotalCacheBytes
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
            val untrackedStaged = computeUntrackedStagedBytesOnDiskLocked()

            var idx = 0
            while (genBytes + incomingBytes > quota.maxGenerationTotalBytes ||
                genCount + 1 > quota.maxGenerationFileCount ||
                otherGenBytes + genBytes + otherActiveStagedBytes + untrackedStaged + incomingBytes > quota.maxTotalCacheBytes
            ) {
                if (idx >= committedInGen.size) {
                    return IntegrationErrorCode.QUOTA_EXCEEDED
                }
                val victim = committedInGen[idx++]
                try {
                    fileOps.deleteEntryNoFollowDurable(genDir, victim.file)
                } catch (_: Throwable) {
                    return IntegrationErrorCode.QUOTA_EXCEEDED
                }
                genBytes -= victim.sizeBytes
                genCount -= 1
            }
            null
        } catch (_: SymlinkOrNonRegularException) {
            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
        } catch (_: Throwable) {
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
