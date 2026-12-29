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
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock

/**
 * Single-assignment fail-closed [EpochLivenessOracle] holder to break construction-time cycles
 * between [ColdStartSessionCoordinator] and [GenerationScopedMediaCache].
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
    val cancelled: AtomicBoolean = AtomicBoolean(false),
)

/**
 * Private, no-backup, generation-scoped media cache with:
 * - Non-reusable [OwnerIncarnation] authority and shared [CanonicalScopeAuthority.scopeLock]
 *   across owner incarnations (strict lock order: `lifecycleLock -> scopeLock -> cacheLock`).
 * - Unique per-sink/lease [ReservationKey] quota registry accounting for ALL physical files
 *   (committed + active reserved + untracked/orphan/failed-delete staged files) plus a hard cap
 *   on concurrent active sinks/leases (`maxConcurrentActiveSinks`).
 * - Unified [BoundedMediaSink] AND lock-free 3-phase [TrustedMediaStagingLease] (for Rust
 *   `BoundedMediaDestination::StagedFile`, with internal-only trusted paths, zero foreign
 *   callbacks under `scopeLock`/`cacheLock`, and post-rename durability quarantine).
 * - Non-blocking close invalidation + outside-`lifecycleLock` drain gating ownership handoff
 *   until zero active readers and native writers remain.
 * - Lock-free `consumer` invocation in [readVerifiedChunks] with pre-delivery magic validation
 *   and post-callback final presentation check.
 */
class GenerationScopedMediaCache internal constructor(
    override val namespaceId: String,
    private val cacheRootDir: File,
    private val livenessOracle: EpochLivenessOracle,
    private val quota: MediaQuotaConfig = MediaQuotaConfig(),
    private val fileOps: MediaCacheFileOps = PosixMediaCacheFileOps(),
) : PrivateCacheNamespaceCleaner, MediaPresentationReader {

    private val cacheLock = ReentrantLock()
    private val drainLock = ReentrantLock()
    private val allDrainedCondition = drainLock.newCondition()
    private var activeReaderCount: Int = 0
    private var activeNativeWriterCount: Int = 0
    private val activeReaderStreams = HashSet<InputStream>()
    private val deferredDrainCallbacks = ArrayList<() -> Unit>()

    private val sinkIdGenerator = AtomicLong(1L)
    private val activeReservations = HashMap<ReservationKey, SinkReservation>()

    @Volatile
    private var cacheRevoked: Boolean = false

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
     * Phase 1 of close (non-blocking): immediately revokes cache authority, signals cancellation
     * to all active native writers, closes open staging channels & active reader streams, and
     * clears this incarnation's reservations without blocking.
     */
    override fun beginRevokeAuthorityNonBlocking() {
        cacheRevoked = true
        withScopeAndCacheLock { lease ->
            cancelAndCloseAllActiveSinksLocked()
            activeReservations.clear()
            if (lease === fallbackAuthorityLease) {
                lease.revokeLocked()
            }
        }
        drainLock.lock()
        try {
            for (stream in activeReaderStreams) {
                try {
                    stream.close()
                } catch (_: Throwable) {
                    // Best-effort interrupt of blocked reader.
                }
            }
        } finally {
            drainLock.unlock()
        }
    }

    /**
     * Phase 2 of close (executed OUTSIDE `lifecycleLock`): waits up to [timeoutMillis] for BOTH
     * `activeReaderCount == 0` AND `activeNativeWriterCount == 0`.
     *
     * Returns `true` ONLY when fully drained. If still active after timeout, registers
     * [onLaterDrained] to fire when the last active reader/writer exits so ownership handoff
     * remains gated until no old writer or reader can touch the shared namespace.
     */
    override fun awaitDrainedOutsideLifecycleLock(
        timeoutMillis: Long,
        onLaterDrained: (() -> Unit)?,
    ): Boolean {
        drainLock.lock()
        try {
            var remainingNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMillis.coerceAtLeast(0L))
            while ((activeReaderCount > 0 || activeNativeWriterCount > 0) && remainingNanos > 0L) {
                try {
                    remainingNanos = allDrainedCondition.awaitNanos(remainingNanos)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
            if (activeReaderCount == 0 && activeNativeWriterCount == 0) {
                return true
            }
            if (onLaterDrained != null) {
                deferredDrainCallbacks.add(onLaterDrained)
            }
            return false
        } finally {
            drainLock.unlock()
        }
    }

    override fun cancelAndAwaitNativeWritersDrained(timeoutMillis: Long): Boolean {
        withScopeAndCacheLock {
            cancelAndCloseAllActiveSinksLocked()
            activeReservations.clear()
        }
        drainLock.lock()
        try {
            var remainingNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMillis.coerceAtLeast(0L))
            while (activeNativeWriterCount > 0 && remainingNanos > 0L) {
                try {
                    remainingNanos = allDrainedCondition.awaitNanos(remainingNanos)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
            return activeNativeWriterCount == 0
        } finally {
            drainLock.unlock()
        }
    }

    override fun revokeAuthorityAndDrain() {
        beginRevokeAuthorityNonBlocking()
        awaitDrainedOutsideLifecycleLock(timeoutMillis = 2_000L, onLaterDrained = null)
    }

    /**
     * Opens a bounded, owner-, epoch-, and generation-scoped [BoundedMediaSink].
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

            // Enforce concurrent active sink/FD limit.
            if (activeReservations.size >= quota.maxConcurrentActiveSinks) {
                return@withScopeAndCacheLock IntegrationResult.Failure(
                    IntegrationErrorCode.QUOTA_EXCEEDED,
                )
            }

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
            activeReservations[resKey] = SinkReservation(
                key = resKey,
                tempFile = tempFile,
                tempFileName = tempFileName,
                reservedBytes = 0L,
                channel = channel,
            )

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
     * Accounts for ALL physical files on disk (committed + active reserved + untracked/orphan/
     * failed-delete files) and safely evicts oldest same-generation committed entries BEFORE
     * granting the lease. Enforces `maxConcurrentActiveSinks` so zero-byte leases/FDs cannot be
     * allocated unboundedly. Raw paths stay strictly `internal` to the trusted bridge layer.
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

            // Hard cap on concurrent active leases/sinks (prevents zero-byte lease/FD exhaustion).
            if (activeReservations.size >= quota.maxConcurrentActiveSinks) {
                return@withScopeAndCacheLock IntegrationResult.Failure(
                    IntegrationErrorCode.QUOTA_EXCEEDED,
                )
            }

            val genDir = generationDir(request.generation)
            val dirCheck = ensureSafeGenerationDirLocked(genDir)
            if (dirCheck != null) return@withScopeAndCacheLock IntegrationResult.Failure(dirCheck)

            val finalFileName =
                "${request.assetKey.safeStoragePrefix}.${UUID.randomUUID()}${TrustedMediaAssetKey.COMMITTED_SUFFIX}"
            val targetFile = File(genDir, finalFileName)
            // Safely reserve & evict BEFORE any native writes, accounting for ALL physical files
            // (including existing committed files for the same key + active reserved + untracked/orphan).
            val quotaError = enforceQuotasWithinGenerationLocked(
                genDir = genDir,
                generation = request.generation,
                incomingBytes = reserveBytes,
                otherActiveStagedBytes = totalActiveReservedBytesLocked(),
                excludingReservationKey = null,
                pinnedTargetFileName = request.assetKey.safeStorageFileName,
                activeGenerationReservationsCount = countActiveReservationsForGenerationLocked(
                    request.generation,
                ),
            )
            if (quotaError != null) {
                return@withScopeAndCacheLock IntegrationResult.Failure(quotaError)
            }

            val tempFileName = "$TEMP_PREFIX${UUID.randomUUID()}$TEMP_SUFFIX"
            val tempFile = File(genDir, tempFileName)

            val resKey = ReservationKey(
                ownerIncarnation = lease.incarnation,
                epoch = request.epoch,
                generation = request.generation,
                sinkId = sinkIdGenerator.getAndIncrement(),
            )
            val cancelFlag = AtomicBoolean(false)
            activeReservations[resKey] = SinkReservation(
                key = resKey,
                tempFile = tempFile,
                tempFileName = tempFileName,
                reservedBytes = reserveBytes,
                channel = null,
                cancelled = cancelFlag,
            )

            drainLock.lock()
            try {
                activeNativeWriterCount += 1
            } finally {
                drainLock.unlock()
            }

            IntegrationResult.Success(
                GenerationStagingLease(
                    request = request,
                    reservationKey = resKey,
                    genDir = genDir,
                    tempFile = tempFile,
                    targetFile = targetFile,
                    finalFileName = finalFileName,
                    reservedBytes = reserveBytes,
                    cancelledFlag = cancelFlag,
                ),
            )
        }
    }

    /**
     * Trusted internal accessor for the JNI/Rust `StagedFile` bridge to obtain the allocated
     * `tempPath`/`finalPath` without exposing raw paths on the public interface.
     */
    internal fun trustedPathsFor(lease: TrustedMediaStagingLease): TrustedStagedPaths? =
        (lease as? GenerationStagingLease)?.pathsFor(this)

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

            cancelAndCloseAllActiveSinksLocked()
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
     * 2. Releases `cacheLock` and `scopeLock` BEFORE invoking [consumer] (zero lock inversion).
     * 3. Re-verifies owner authority and epoch before each chunk AND in a final presentation check
     *    AFTER the last consumer callback so stale UI publication is never allowed.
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
            val targetFile = File(genDir, entry.storageFileName)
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

                    drainLock.lock()
                    try {
                        if (cacheRevoked || !lease.isAuthoritative()) {
                            stream.close()
                            return@withScopeAndCacheLock IntegrationErrorCode.OWNER_CONFLICT
                        }
                        activeReaderCount += 1
                        activeReaderStreams.add(stream)
                    } finally {
                        drainLock.unlock()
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

        val stream = openedStream ?: return IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
        val lease = leaseRef ?: return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
        try {
            var totalRead = initialLen.toLong()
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
            // Final presentation check AFTER last callback: reject stale UI publication!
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
            onReaderExited(stream)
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

    private fun onReaderExited(stream: InputStream) {
        val callbacksToFire: List<() -> Unit>
        drainLock.lock()
        try {
            activeReaderStreams.remove(stream)
            activeReaderCount = (activeReaderCount - 1).coerceAtLeast(0)
            callbacksToFire = collectDrainCallbacksIfIdleLocked()
        } finally {
            drainLock.unlock()
        }
        for (cb in callbacksToFire) {
            cb()
        }
    }

    private fun onNativeWriterExited() {
        val callbacksToFire: List<() -> Unit>
        drainLock.lock()
        try {
            activeNativeWriterCount = (activeNativeWriterCount - 1).coerceAtLeast(0)
            callbacksToFire = collectDrainCallbacksIfIdleLocked()
        } finally {
            drainLock.unlock()
        }
        for (cb in callbacksToFire) {
            cb()
        }
    }

    private fun collectDrainCallbacksIfIdleLocked(): List<() -> Unit> {
        if (activeReaderCount == 0 && activeNativeWriterCount == 0) {
            allDrainedCondition.signalAll()
            if (deferredDrainCallbacks.isNotEmpty()) {
                val copy = ArrayList(deferredDrainCallbacks)
                deferredDrainCallbacks.clear()
                return copy
            }
        }
        return emptyList()
    }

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

        override fun writeChunk(chunk: ByteArray): IntegrationResult<Unit> {
            return synchronized(sinkLock) {
                if (finished) {
                    return@synchronized IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
                }
                if (chunk.size > quota.maxChunkBytes) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(
                        IntegrationErrorCode.CHUNK_LIMIT_EXCEEDED,
                    )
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
                        return@synchronized IntegrationResult.Failure(err)
                    }
                    return@synchronized IntegrationResult.Success(Unit)
                }

                val nextTotal = writtenBytes + chunk.size.toLong()
                if (nextTotal > maxEntryBytes) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED)
                }
                if (request.expectedLength != null && nextTotal > request.expectedLength) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(
                        IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                    )
                }

                val reserveError: IntegrationErrorCode? = withScopeAndCacheLock { lease ->
                    val authErr = verifyAuthorityAndActiveEpochLocked(
                        lease = lease,
                        expectedEpoch = request.epoch,
                        expectedGeneration = request.generation,
                    )
                    if (authErr != null) return@withScopeAndCacheLock authErr

                    val res = activeReservations[reservationKey]
                        ?: return@withScopeAndCacheLock IntegrationErrorCode.STALE_EPOCH

                    val otherActiveStagedBytes = totalActiveReservedBytesLocked(excluding = reservationKey)
                    val quotaErr = enforceQuotasWithinGenerationLocked(
                        genDir = genDir,
                        generation = request.generation,
                        incomingBytes = res.reservedBytes + chunk.size.toLong(),
                        otherActiveStagedBytes = otherActiveStagedBytes,
                        excludingReservationKey = reservationKey,
                        pinnedTargetFileName = request.assetKey.safeStorageFileName,
                        activeGenerationReservationsCount = countActiveReservationsForGenerationLocked(
                            request.generation,
                            excluding = reservationKey,
                        ),
                    )
                    if (quotaErr != null) {
                        return@withScopeAndCacheLock quotaErr
                    }
                    res.reservedBytes += chunk.size.toLong()
                    null
                }
                if (reserveError != null) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(reserveError)
                }

                if (headerProbeLen < headerProbe.size) {
                    val toCopy = minOf(chunk.size, headerProbe.size - headerProbeLen)
                    System.arraycopy(chunk, 0, headerProbe, headerProbeLen, toCopy)
                    headerProbeLen += toCopy
                    if (MediaContentValidator.isHtmlOrXmlErrorPayload(headerProbe, headerProbeLen)) {
                        abortLocked()
                        return@synchronized IntegrationResult.Failure(
                            IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                        )
                    }
                }

                val ch = channel
                if (ch == null || !ch.isOpen) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
                }

                try {
                    val buf = ByteBuffer.wrap(chunk)
                    while (buf.hasRemaining()) {
                        ch.write(buf)
                    }
                    writtenBytes = nextTotal
                } catch (_: Throwable) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
                }

                IntegrationResult.Success(Unit)
            }
        }

        override fun commit(): IntegrationResult<PublishedMediaEntry> {
            return synchronized(sinkLock) {
                if (finished) {
                    return@synchronized IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
                }
                if (writtenBytes <= 0L) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(
                        IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                    )
                }
                if (request.expectedLength != null && writtenBytes != request.expectedLength) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(
                        IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                    )
                }

                val detectedMagic = MediaContentValidator.validatePayloadHeader(
                    prefix = headerProbe,
                    length = headerProbeLen,
                    expectedKind = request.expectedKind,
                    declaredContentType = request.declaredContentType,
                )
                if (detectedMagic == null) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(
                        IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                    )
                }

                val ch = channel
                if (ch == null || !ch.isOpen) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH)
                }

                try {
                    ch.force(true)
                    ch.close()
                    channel = null
                } catch (_: Throwable) {
                    abortLocked()
                    return@synchronized IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED)
                }

                withScopeAndCacheLock { lease ->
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
                        generation = request.generation,
                        incomingBytes = writtenBytes,
                        otherActiveStagedBytes = otherActiveStagedBytes,
                        excludingReservationKey = reservationKey,
                        pinnedTargetFileName = targetFile.name,
                        activeGenerationReservationsCount = countActiveReservationsForGenerationLocked(
                            request.generation,
                            excluding = reservationKey,
                        ),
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
        }

        override fun abort() {
            synchronized(sinkLock) {
                abortLocked()
            }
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
        private val finalFileName: String,
        override val reservedBytes: Long,
        private val cancelledFlag: AtomicBoolean,
    ) : TrustedMediaStagingLease {

        private val leaseLock = Any()
        private var preparedToken: PreparedRustPublishToken? = null
        private var finished: Boolean = false
        private var writerCountReleased: Boolean = false
        private val writerExitPending = AtomicBoolean(false)

        // Deferred drain callbacks may claim lifecycle authority. Never call them
        // while leaseLock, cacheLock or scopeLock is held.
        private inline fun <T> withLeaseLock(block: () -> T): T {
            try {
                return synchronized(leaseLock) { block() }
            } finally {
                if (writerExitPending.getAndSet(false)) onNativeWriterExited()
            }
        }

        private val internalPaths: TrustedStagedPaths = TrustedStagedPaths(
            tempPath = tempFile.toPath(),
            finalPath = targetFile.toPath(),
        )

        fun pathsFor(requester: GenerationScopedMediaCache): TrustedStagedPaths? =
            synchronized(leaseLock) {
                if (requester !== this@GenerationScopedMediaCache || finished || preparedToken != null || isCancelled()) {
                    return@synchronized null
                }
                withScopeAndCacheLock { owner ->
                    if (verifyAuthorityAndActiveEpochLocked(owner, request.epoch, request.generation) != null ||
                        !activeReservations.containsKey(reservationKey)
                    ) null else internalPaths
                }
            }

        override fun isCancelled(): Boolean = cancelledFlag.get() || cacheRevoked

        override fun prepareForRustPublish(): IntegrationResult<PreparedRustPublishToken> {
            return withLeaseLock {
                if (finished || preparedToken != null) {
                    return@withLeaseLock IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
                }

                withScopeAndCacheLock { lease ->
                    val authErr = verifyAuthorityAndActiveEpochLocked(
                        lease = lease,
                        expectedEpoch = request.epoch,
                        expectedGeneration = request.generation,
                    )
                    if (authErr != null) {
                        finishAndReleaseLocked(deleteTemp = false, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(authErr)
                    }
                    if (isCancelled() || !activeReservations.containsKey(reservationKey)) {
                        finishAndReleaseLocked(deleteTemp = false, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.STALE_EPOCH,
                        )
                    }

                    if (fileOps.probeDirectoryNoFollow(cacheRootDir) != DirPresence.DIRECTORY ||
                        fileOps.probeDirectoryNoFollow(genDir) != DirPresence.DIRECTORY
                    ) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    }

                    // Unique lease-bound targetFile MUST NOT exist before Rust PublishPermit rename!
                    val targetPresence = try {
                        fileOps.probeFileNoFollow(targetFile)
                    } catch (_: Throwable) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.IO_FAILED,
                        )
                    }
                    if (targetPresence != FilePresence.ABSENT) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            if (targetPresence == FilePresence.NON_REGULAR_ENTRY) {
                                IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
                            } else {
                                IntegrationErrorCode.IO_FAILED
                            },
                        )
                    }

                    val actualSize = try {
                        fileOps.regularFileSizeNoFollow(tempFile)
                    } catch (_: SymlinkOrNonRegularException) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    } catch (_: Throwable) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.IO_FAILED,
                        )
                    }

                    // Native stream MUST NOT exceed its remaining reserved budget!
                    if (actualSize <= 0L || actualSize > reservedBytes) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            if (actualSize > reservedBytes) {
                                IntegrationErrorCode.QUOTA_EXCEEDED
                            } else {
                                IntegrationErrorCode.CONTENT_VALIDATION_FAILED
                            },
                        )
                    }
                    if (request.expectedLength != null && actualSize != request.expectedLength) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                        )
                    }

                    // Stream-validate 64-byte magic/type AND compute SHA-256 identity in bounded
                    // 8 KiB chunks (zero full-file memory buffering).
                    val validated = streamValidateAndHashNoFollow(
                        file = tempFile,
                        expectedSize = actualSize,
                        expectedKind = request.expectedKind,
                        declaredContentType = request.declaredContentType,
                    )
                    if (validated == null) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                        )
                    }

                    val otherActiveStagedBytes = totalActiveReservedBytesLocked(excluding = reservationKey)
                    val quotaError = enforceQuotasWithinGenerationLocked(
                        genDir = genDir,
                        generation = request.generation,
                        incomingBytes = actualSize,
                        otherActiveStagedBytes = otherActiveStagedBytes,
                        excludingReservationKey = reservationKey,
                        pinnedTargetFileName = request.assetKey.safeStorageFileName,
                        activeGenerationReservationsCount = countActiveReservationsForGenerationLocked(
                            request.generation,
                            excluding = reservationKey,
                        ),
                    )
                    if (quotaError != null) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(quotaError)
                    }

                    tempFile.setReadable(true, true)
                    tempFile.setWritable(false, false)
                    // Locks are released cleanly BEFORE Rust executes rename under PublishPermit!
                    val token = PreparedRustPublishToken(
                        leaseId = reservationKey.sinkId,
                        expectedActualSize = actualSize,
                        detectedMagic = validated.magic,
                        expectedSha256 = validated.sha256,
                    )
                    preparedToken = token
                    IntegrationResult.Success(token)
                }
            }
        }

        override fun confirmRustPublished(
            token: PreparedRustPublishToken,
        ): IntegrationResult<PublishedMediaEntry> {
            return withLeaseLock {
                // Reject double-confirm, unprepared lease, or cross-lease token!
                if (finished || preparedToken !== token || token.leaseId != reservationKey.sinkId) {
                    return@withLeaseLock IntegrationResult.Failure(IntegrationErrorCode.INVALID_INPUT)
                }

                withScopeAndCacheLock { lease ->
                    val authErr = verifyAuthorityAndActiveEpochLocked(
                        lease = lease,
                        expectedEpoch = request.epoch,
                        expectedGeneration = request.generation,
                    )
                    if (authErr != null) {
                        finishAndReleaseLocked(deleteTemp = false, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(authErr)
                    }
                    if (isCancelled() || !activeReservations.containsKey(reservationKey)) {
                        finishAndReleaseLocked(deleteTemp = false, deleteTarget = false)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.STALE_EPOCH,
                        )
                    }

                    try {
                        // Proof of actual rename: staging tempFile MUST now be ABSENT!
                        if (fileOps.probeFileNoFollow(tempFile) != FilePresence.ABSENT) {
                            finishAndReleaseLocked(deleteTemp = true, deleteTarget = true)
                            return@withScopeAndCacheLock IntegrationResult.Failure(
                                IntegrationErrorCode.IO_FAILED,
                            )
                        }

                        // Post-rename durability fsync + identity verification of THIS lease's unique targetFile.
                        fileOps.fsyncDirectoryNoFollow(genDir)
                        val publishedSize = fileOps.regularFileSizeNoFollow(targetFile)
                        if (publishedSize != token.expectedActualSize) {
                            finishAndReleaseLocked(deleteTemp = true, deleteTarget = true)
                            return@withScopeAndCacheLock IntegrationResult.Failure(
                                IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                            )
                        }
                        val publishedCheck = streamValidateAndHashNoFollow(
                            file = targetFile,
                            expectedSize = token.expectedActualSize,
                            expectedKind = request.expectedKind,
                            declaredContentType = request.declaredContentType,
                        )
                        if (publishedCheck == null ||
                            publishedCheck.magic != token.detectedMagic ||
                            !token.matchesDigest(publishedCheck.sha256)
                        ) {
                            finishAndReleaseLocked(deleteTemp = true, deleteTarget = true)
                            return@withScopeAndCacheLock IntegrationResult.Failure(
                                IntegrationErrorCode.CONTENT_VALIDATION_FAILED,
                            )
                        }
                    } catch (_: SymlinkOrNonRegularException) {
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = true)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED,
                        )
                    } catch (_: Throwable) {
                        // Failed post-rename durability: delete ONLY this lease's unique files,
                        // never touching another concurrent or prior successful publication!
                        finishAndReleaseLocked(deleteTemp = true, deleteTarget = true)
                        return@withScopeAndCacheLock IntegrationResult.Failure(
                            IntegrationErrorCode.IO_FAILED,
                        )
                    }

                    activeReservations.remove(reservationKey)
                    finished = true
                    preparedToken = null
                    releaseNativeWriterCountOnce()
                    IntegrationResult.Success(
                        PublishedMediaEntry(
                            epoch = request.epoch,
                            generation = request.generation,
                            assetKey = request.assetKey,
                            actualLength = token.expectedActualSize,
                            detectedMagic = token.detectedMagic,
                            declaredContentType = request.declaredContentType,
                            ownerIncarnation = lease.incarnation,
                            storageFileName = finalFileName,
                        ),
                    )
                }
            }
        }

        override fun abort() {
            withLeaseLock {
                if (finished) return
                finished = true
                preparedToken = null
                withScopeAndCacheLock { lease ->
                    val removed = activeReservations.remove(reservationKey)
                    if (removed != null && isAuthorityValid(lease)) {
                        fileOps.deleteBestEffortNoFollow(tempFile)
                        // A cancelled native operation may have already renamed this lease's unique target.
                        // It has no published presentation handle; remove only this lease's target.
                        fileOps.deleteBestEffortNoFollow(targetFile)
                    }
                }
                releaseNativeWriterCountOnce()
            }
        }

        private fun finishAndReleaseLocked(deleteTemp: Boolean, deleteTarget: Boolean) {
            finished = true
            preparedToken = null
            val removed = activeReservations.remove(reservationKey)
            if (removed != null) {
                if (deleteTemp) {
                    fileOps.deleteBestEffortNoFollow(tempFile)
                }
                if (deleteTarget) {
                    fileOps.deleteBestEffortNoFollow(targetFile)
                    try {
                        fileOps.fsyncDirectoryNoFollow(genDir)
                    } catch (_: Throwable) {
                        // Best-effort fsync after quarantining unverified lease artifact.
                    }
                }
            }
            releaseNativeWriterCountOnce()
        }

        private fun releaseNativeWriterCountOnce() {
            if (!writerCountReleased) {
                writerCountReleased = true
                writerExitPending.set(true)
            }
        }
    }

    private class StreamValidationDigest(
        val magic: MediaMagicKind,
        val sha256: ByteArray,
    )

    private fun streamValidateAndHashNoFollow(
        file: File,
        expectedSize: Long,
        expectedKind: MediaExpectedKind,
        declaredContentType: MediaContentType?,
    ): StreamValidationDigest? {
        val headerProbe = ByteArray(MediaContentValidator.MAGIC_PROBE_BYTES)
        var headerLen = 0
        var totalRead = 0L
        val digest = MessageDigest.getInstance("SHA-256")
        val chunk = ByteArray(8192)
        try {
            Files.newInputStream(
                file.toPath(),
                StandardOpenOption.READ,
                LinkOption.NOFOLLOW_LINKS,
            ).use { input ->
                while (true) {
                    val n = input.read(chunk)
                    if (n < 0) break
                    if (n == 0) continue
                    totalRead += n.toLong()
                    if (totalRead > expectedSize) return null
                    if (headerLen < headerProbe.size) {
                        val toCopy = minOf(n, headerProbe.size - headerLen)
                        System.arraycopy(chunk, 0, headerProbe, headerLen, toCopy)
                        headerLen += toCopy
                    }
                    digest.update(chunk, 0, n)
                }
            }
        } catch (_: Throwable) {
            return null
        }
        if (totalRead != expectedSize) return null
        val magic = MediaContentValidator.validatePayloadHeader(
            prefix = headerProbe,
            length = headerLen,
            expectedKind = expectedKind,
            declaredContentType = declaredContentType,
        ) ?: return null
        return StreamValidationDigest(magic = magic, sha256 = digest.digest())
    }

    private fun verifyAuthorityAndActiveEpochLocked(
        lease: ScopeAuthorityLease,
        expectedEpoch: LifecycleEpoch,
        expectedGeneration: AccountGeneration,
    ): IntegrationErrorCode? =
        checkAuthorityAndActiveEpochLockFree(lease, expectedEpoch, expectedGeneration)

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

    private fun countActiveReservationsForGenerationLocked(
        generation: AccountGeneration,
        excluding: ReservationKey? = null,
    ): Int {
        var count = 0
        for ((key, _) in activeReservations) {
            if (key != excluding && key.generation == generation) {
                count += 1
            }
        }
        return count
    }

    private fun cancelAndCloseAllActiveSinksLocked() {
        for (res in activeReservations.values) {
            res.cancelled.set(true)
            try {
                res.channel?.close()
            } catch (_: Throwable) {
                // Best-effort close of open file descriptors on logout/drain.
            } finally {
                res.channel = null
            }
        }
    }

    private fun totalActiveReservedBytesForGenerationLocked(
        generation: AccountGeneration,
        excluding: ReservationKey? = null,
    ): Long {
        var sum = 0L
        for ((key, res) in activeReservations) {
            if (key != excluding && key.generation == generation) {
                sum += res.reservedBytes
            }
        }
        return sum
    }

    @Throws(IOException::class)
    private fun computeUntrackedStagedBytesOnDiskLocked(): Long {
        when (fileOps.probeDirectoryNoFollow(cacheRootDir)) {
            DirPresence.ABSENT -> return 0L
            DirPresence.NON_DIRECTORY -> throw SymlinkOrNonRegularException()
            DirPresence.DIRECTORY -> Unit
        }
        val activeNames = activeReservations.values.mapTo(HashSet()) { it.tempFileName }
        var total = 0L
        for (entryPath in fileOps.listEntriesNoFollow(cacheRootDir)) {
            val attrs = Files.readAttributes(
                entryPath,
                BasicFileAttributes::class.java,
                LinkOption.NOFOLLOW_LINKS,
            )
            if (attrs.isSymbolicLink) throw SymlinkOrNonRegularException()
            if (!attrs.isDirectory) continue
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
                    if (!childAttrs.isRegularFile) throw SymlinkOrNonRegularException()
                    total += childAttrs.size()
                }
            }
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
        generation: AccountGeneration,
        incomingBytes: Long,
        otherActiveStagedBytes: Long,
        excludingReservationKey: ReservationKey?,
        pinnedTargetFileName: String,
        activeGenerationReservationsCount: Int = 0,
    ): IntegrationErrorCode? {
        val activeGenStagedBytes =
            totalActiveReservedBytesForGenerationLocked(generation, excluding = excludingReservationKey)
        if (incomingBytes + activeGenStagedBytes > quota.maxGenerationTotalBytes ||
            incomingBytes + otherActiveStagedBytes > quota.maxTotalCacheBytes
        ) {
            return IntegrationErrorCode.QUOTA_EXCEEDED
        }
        return try {
            val evictableInGen = ArrayList<CommittedEntryMeta>()
            var pinnedTargetBytes = 0L
            var pinnedTargetCount = 0
            for (path in fileOps.listEntriesNoFollow(genDir)) {
                val name = path.fileName?.toString() ?: continue
                if (!name.endsWith(TrustedMediaAssetKey.COMMITTED_SUFFIX)) continue
                val attrs = Files.readAttributes(
                    path,
                    BasicFileAttributes::class.java,
                    LinkOption.NOFOLLOW_LINKS,
                )
                if (!attrs.isRegularFile) {
                    return IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED
                }
                if (name == pinnedTargetFileName ||
                    name.startsWith("${pinnedTargetFileName.removeSuffix(TrustedMediaAssetKey.COMMITTED_SUFFIX)}.")
                ) {
                    // Existing same-key target remains physically on disk until atomic rename;
                    // MUST be counted in physical quota (never excluded and never pre-deleted!).
                    pinnedTargetBytes += attrs.size()
                    pinnedTargetCount += 1
                    continue
                }
                evictableInGen.add(
                    CommittedEntryMeta(
                        file = path.toFile(),
                        sizeBytes = attrs.size(),
                        lastModifiedMillis = attrs.lastModifiedTime().toMillis(),
                    ),
                )
            }
            evictableInGen.sortBy { it.lastModifiedMillis }

            var evictableBytes = evictableInGen.sumOf { it.sizeBytes }
            var evictableCount = evictableInGen.size
            val otherGenBytes = computeOtherGenerationsBytesLocked(genDir.name)
            val untrackedStaged = computeUntrackedStagedBytesOnDiskLocked()

            var idx = 0
            while (pinnedTargetBytes + evictableBytes + activeGenStagedBytes + incomingBytes > quota.maxGenerationTotalBytes ||
                pinnedTargetCount + evictableCount + activeGenerationReservationsCount + 1 > quota.maxGenerationFileCount ||
                otherGenBytes + pinnedTargetBytes + evictableBytes + otherActiveStagedBytes + untrackedStaged + incomingBytes > quota.maxTotalCacheBytes
            ) {
                if (idx >= evictableInGen.size) {
                    return IntegrationErrorCode.QUOTA_EXCEEDED
                }
                val victim = evictableInGen[idx++]
                try {
                    fileOps.deleteEntryNoFollowDurable(genDir, victim.file)
                } catch (_: Throwable) {
                    return IntegrationErrorCode.QUOTA_EXCEEDED
                }
                evictableBytes -= victim.sizeBytes
                evictableCount -= 1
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
