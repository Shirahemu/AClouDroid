package app.acloudroid.suite.securestorage.integration

import app.acloudroid.suite.securestorage.SessionStoreResult
import java.security.MessageDigest

/**
 * Structured, non-sensitive error codes for the Secure Storage & Cache integration boundary.
 *
 * Never embeds raw exceptions, filesystem paths, account identifiers, cookies, or signed URLs.
 */
enum class IntegrationErrorCode(
    val safeMessage: String,
) {
    GATE_CLOSED("Cold-start cleanup gate is closed; verified cleanup is required before sign-in"),
    CLEANUP_PENDING("Cleanup is pending due to prior logout or uncertain state; retry cleanup"),
    CLEANUP_FAILED("Failed to confirm complete durable cleanup of session and private caches"),
    SESSION_READ_FAILED("Failed to read or probe session storage state"),
    SESSION_WRITE_FAILED("Failed to persist session before commit; prior state unchanged"),
    SESSION_COMMIT_UNCERTAIN("Session commit durability is uncertain; entered CleanupPending"),
    STALE_EPOCH("Operation rejected because its lifecycle epoch is no longer active"),
    GENERATION_MISMATCH("Operation rejected because its account generation does not match active state"),
    INVALID_INPUT("Invalid or out-of-bounds integration input"),
    QUOTA_EXCEEDED("Private media cache quota or entry size limit exceeded"),
    CHUNK_LIMIT_EXCEEDED("Media write chunk exceeds configured maximum chunk size"),
    CONTENT_VALIDATION_FAILED("Media payload failed actual length, type, or magic-byte validation"),
    SYMLINK_OR_NON_REGULAR_REJECTED("Refused to follow symlink or non-regular filesystem entry"),
    IO_FAILED("Private storage I/O operation failed"),
    OWNER_CONFLICT("Competing owner instance attempted to claim an already-owned scope"),
}

/**
 * Explicit fail-closed result type for integration operations.
 */
sealed class IntegrationResult<out T> {
    data class Success<T>(val value: T) : IntegrationResult<T>()

    data class Failure(val error: IntegrationErrorCode) : IntegrationResult<Nothing>()

    val isSuccess: Boolean
        get() = this is Success

    val isFailure: Boolean
        get() = this is Failure

    fun getOrNull(): T? = when (this) {
        is Success -> value
        is Failure -> null
    }

    fun errorOrNull(): IntegrationErrorCode? = when (this) {
        is Success -> null
        is Failure -> error
    }
}

/**
 * Monotonic in-process lifecycle epoch used to fence I/O, cleanup retries, and media presentation.
 *
 * Advances on every cold-start cleanup, logout, sign-in commit, and uncertain-commit quarantine.
 */
@JvmInline
value class LifecycleEpoch(val value: Long) {
    init {
        require(value >= 0L) { "LifecycleEpoch must be non-negative" }
    }
}

/**
 * Non-negative session/account generation identifier matching Rust `u64` (within signed `jlong` range).
 *
 * Note on JNI interface matrix: Rust uses `u64`, whereas JNI `jlong` is signed 64-bit; values
 * outside `0..Long.MAX_VALUE` cannot be represented without a wider wire encoding and are rejected.
 */
@JvmInline
value class AccountGeneration(val value: Long) {
    init {
        require(value >= 0L) { "AccountGeneration must be non-negative" }
    }
}

/**
 * Deterministic state machine for the cold-start & session lifecycle gate.
 */
enum class LifecycleGateState {
    /** Initial state on every cold start; no session restore is ever performed. */
    CLOSED_COLD_START,

    /** Fail-closed state after logout, cleanup failure, or uncertain commit until retry succeeds. */
    CLEANUP_PENDING,

    /** Verified clean: ciphertext, Keystore key, and all private cache namespaces durably removed. */
    READY_FOR_SIGN_IN,

    /** Explicit sign-in durably committed for the current epoch and generation. */
    ACTIVE_SESSION,
}

/**
 * Non-reusable, process-wide monotonic owner incarnation identifier.
 *
 * Prevents a closed owner (or stale handle/entry from an earlier owner) from ever reading,
 * writing, aborting, or deleting files belonging to a newer owner over the same scope — even
 * if the newer owner reuses the same generation number and asset key.
 */
@JvmInline
value class OwnerIncarnation(val value: Long) {
    init {
        require(value > 0L) { "OwnerIncarnation must be positive" }
    }
}

/**
 * Immutable snapshot of the coordinator gate state for non-mutating inspection and fencing.
 */
data class LifecycleGateSnapshot(
    val state: LifecycleGateState,
    val epoch: LifecycleEpoch,
    val activeGeneration: AccountGeneration?,
    val ownerIncarnation: OwnerIncarnation = OwnerIncarnation(1L),
)

/**
 * Token returned when an explicit sign-in commits, binding subsequent I/O and presentation calls.
 */
data class ActiveSessionToken(
    val epoch: LifecycleEpoch,
    val generation: AccountGeneration,
    val ownerIncarnation: OwnerIncarnation = OwnerIncarnation(1L),
)

/**
 * Narrow JNI-ready boundary for Android Keystore-backed session persistence.
 *
 * Designed as an explicit, narrow interface while the cross-agent JNI interface matrix is
 * finalized. Enforces:
 * - No session restore on cold start ([load] always returns `Success(null)` under no-restore policy).
 * - Byte-array secret handoff (never `String` for DSID/cookie) with immediate internal zeroization.
 * - Strict separation of `WRITE_FAILED` vs `COMMIT_UNCERTAIN`.
 * - Epoch-scoped cleanup to prevent stale cleanup from disturbing a newer account.
 */
interface KeystoreSessionBridge {
    fun saveAtomic(
        regionWireCode: Byte,
        dsidUtf8: ByteArray,
        generation: Long,
        cookieHeaderUtf8: ByteArray,
        clientId: String,
    ): SessionStoreResult<Unit>

    /**
     * Under the first-APK no-restore policy, cold start never restores a persisted session.
     * Fails closed (`READ_FAILED`) if storage probing fails, otherwise returns `Success(null)`.
     */
    fun loadNoRestore(): SessionStoreResult<Nothing?>

    fun markCleanupPending(): SessionStoreResult<Unit>

    fun completeCleanup(): SessionStoreResult<Unit>

    fun completeCleanupIfEpoch(expectedStoreEpoch: Long): SessionStoreResult<Boolean>

    fun isCleanupPending(): SessionStoreResult<Boolean>

    fun currentStoreEpoch(): Long
}

/**
 * Narrow boundary for any private cache namespace that must be durably wiped before the
 * cold-start or post-logout gate may open.
 */
interface PrivateCacheNamespaceCleaner {
    val namespaceId: String

    /**
     * Durably deletes every generation directory, committed artifact, and orphan staging file
     * under this private cache namespace. Returns `Success(Unit)` ONLY when complete deletion
     * is verified on disk.
     */
    fun deleteAllNamespacesDurable(): IntegrationResult<Unit>

    /**
     * Strictly probes (using `NOFOLLOW_LINKS`) whether any artifact, directory, or temp file
     * remains under this namespace. Fails closed on I/O errors or non-regular/symlink entries.
     */
    fun hasAnyArtifacts(): IntegrationResult<Boolean>

    /**
     * Revokes this cache's owner authority and drains/cancels any active sinks, staging leases,
     * and in-flight reads BEFORE ownership is transferred to a new owner on coordinator close.
     */
    fun revokeAuthorityAndDrain() {}
}

/**
 * Narrow read-only liveness oracle consumed by media I/O and presentation layers to verify
 * that an operation's epoch and generation are still active.
 */
interface EpochLivenessOracle {
    fun currentSnapshot(): LifecycleGateSnapshot

    fun isActive(
        expectedEpoch: LifecycleEpoch,
        expectedGeneration: AccountGeneration,
    ): Boolean {
        val snap = currentSnapshot()
        return snap.state == LifecycleGateState.ACTIVE_SESSION &&
            snap.epoch == expectedEpoch &&
            snap.activeGeneration == expectedGeneration
    }
}

/**
 * Supported media container magic signatures matching Rust `icloud_photos::MediaMagic`.
 */
enum class MediaMagicKind {
    JPEG,
    PNG,
    GIF,
    WEBP,
    ISO_BMFF,
}

/**
 * Validation policy matching Rust `icloud_photos::ExpectedMediaKind`.
 */
enum class MediaExpectedKind {
    /** Preview/thumbnail images only (`JPEG`, `PNG`, `GIF`, `WEBP`); rejects `ISO_BMFF`. */
    PREVIEW_IMAGE,

    /** Any recognized photo or video container (`JPEG`, `PNG`, `GIF`, `WEBP`, `ISO_BMFF`). */
    ANY_SUPPORTED_MEDIA,
}

/**
 * Narrow allowlisted MIME content types for media validation.
 */
enum class MediaContentType(val mime: String) {
    IMAGE_JPEG("image/jpeg"),
    IMAGE_PNG("image/png"),
    IMAGE_GIF("image/gif"),
    IMAGE_WEBP("image/webp"),
    IMAGE_HEIC("image/heic"),
    VIDEO_MP4("video/mp4"),
    VIDEO_QUICKTIME("video/quicktime");

    companion object {
        fun fromMimeOrNull(rawMime: String?): MediaContentType? {
            if (rawMime == null) return null
            val base = rawMime.substringBefore(';').trim().lowercase()
            return entries.firstOrNull { it.mime == base }
        }
    }
}

/**
 * Media variant matching Rust `icloud_photos_facade::MediaVariant`.
 */
enum class MediaVariantKind(internal val wireTag: String) {
    THUMBNAIL("thumb"),
    MEDIUM("med"),
    ORIGINAL("orig"),
    VIDEO_COMPLEMENT("vcompl"),
}

/**
 * Trusted, validated media asset key.
 *
 * Untrusted remote filenames are NEVER accepted. On-disk storage names are derived strictly
 * from a SHA-256 digest of `(variant, assetToken)` plus a fixed safe suffix.
 */
class TrustedMediaAssetKey private constructor(
    val assetToken: String,
    val variant: MediaVariantKind,
    internal val safeStorageFileName: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is TrustedMediaAssetKey) return false
        return assetToken == other.assetToken && variant == other.variant
    }

    override fun hashCode(): Int = 31 * assetToken.hashCode() + variant.hashCode()

    override fun toString(): String =
        "TrustedMediaAssetKey(variant=$variant, tokenLen=${assetToken.length})"

    companion object {
        const val MAX_TOKEN_LENGTH: Int = 64
        internal const val COMMITTED_SUFFIX: String = ".med"

        fun create(
            assetToken: String,
            variant: MediaVariantKind,
        ): TrustedMediaAssetKey? {
            if (!isValidAssetToken(assetToken)) return null
            val digest = MessageDigest.getInstance("SHA-256")
                .digest("${variant.wireTag}:$assetToken".toByteArray(Charsets.UTF_8))
            val hex = toLowerHex(digest)
            return TrustedMediaAssetKey(
                assetToken = assetToken,
                variant = variant,
                safeStorageFileName = "$hex.${variant.wireTag}$COMMITTED_SUFFIX",
            )
        }

        fun isValidAssetToken(token: String): Boolean {
            if (token.isEmpty() || token.length > MAX_TOKEN_LENGTH) return false
            for (ch in token) {
                val ok = (ch in '0'..'9') ||
                    (ch in 'A'..'Z') ||
                    (ch in 'a'..'z') ||
                    ch == '-' ||
                    ch == '_'
                if (!ok) return false
            }
            return true
        }

        private fun toLowerHex(bytes: ByteArray): String {
            val digits = "0123456789abcdef"
            val sb = StringBuilder(bytes.size * 2)
            for (b in bytes) {
                val v = b.toInt() and 0xFF
                sb.append(digits[v ushr 4])
                sb.append(digits[v and 0x0F])
            }
            return sb.toString()
        }
    }
}

/**
 * Explicit quotas and chunk bounds for the generation-scoped private media cache.
 */
data class MediaQuotaConfig(
    val maxChunkBytes: Int = DEFAULT_MAX_CHUNK_BYTES,
    val maxThumbnailBytes: Long = DEFAULT_MAX_THUMBNAIL_BYTES,
    val maxFullMediaBytes: Long = DEFAULT_MAX_FULL_MEDIA_BYTES,
    val maxGenerationTotalBytes: Long = DEFAULT_MAX_GENERATION_TOTAL_BYTES,
    val maxGenerationFileCount: Int = DEFAULT_MAX_GENERATION_FILE_COUNT,
    val maxTotalCacheBytes: Long = DEFAULT_MAX_TOTAL_CACHE_BYTES,
) {
    init {
        require(maxChunkBytes in 1..HARD_MAX_CHUNK_BYTES) {
            "maxChunkBytes must be within 1..$HARD_MAX_CHUNK_BYTES"
        }
        require(maxThumbnailBytes > 0L) { "maxThumbnailBytes must be positive" }
        require(maxFullMediaBytes > 0L) { "maxFullMediaBytes must be positive" }
        require(maxGenerationTotalBytes > 0L) { "maxGenerationTotalBytes must be positive" }
        require(maxGenerationFileCount > 0) { "maxGenerationFileCount must be positive" }
        require(maxTotalCacheBytes >= maxGenerationTotalBytes) {
            "maxTotalCacheBytes must be >= maxGenerationTotalBytes"
        }
    }

    fun maxEntryBytesFor(variant: MediaVariantKind, overrideBytes: Long?): Long? {
        val classLimit = when (variant) {
            MediaVariantKind.THUMBNAIL -> maxThumbnailBytes
            MediaVariantKind.MEDIUM,
            MediaVariantKind.ORIGINAL,
            MediaVariantKind.VIDEO_COMPLEMENT,
            -> maxFullMediaBytes
        }
        val cappedByGeneration = minOf(classLimit, maxGenerationTotalBytes)
        if (overrideBytes == null) return cappedByGeneration
        if (overrideBytes <= 0L) return null
        return minOf(cappedByGeneration, overrideBytes)
    }

    companion object {
        const val HARD_MAX_CHUNK_BYTES: Int = 1024 * 1024 // 1 MiB
        const val DEFAULT_MAX_CHUNK_BYTES: Int = 64 * 1024 // 64 KiB
        const val DEFAULT_MAX_THUMBNAIL_BYTES: Long = 16L * 1024L * 1024L
        const val DEFAULT_MAX_FULL_MEDIA_BYTES: Long = 64L * 1024L * 1024L
        const val DEFAULT_MAX_GENERATION_TOTAL_BYTES: Long = 128L * 1024L * 1024L
        const val DEFAULT_MAX_GENERATION_FILE_COUNT: Int = 512
        const val DEFAULT_MAX_TOTAL_CACHE_BYTES: Long = 128L * 1024L * 1024L
    }
}

/**
 * Parameters for opening a bounded, generation- and epoch-scoped media write sink.
 */
data class MediaWriteRequest(
    val epoch: LifecycleEpoch,
    val generation: AccountGeneration,
    val assetKey: TrustedMediaAssetKey,
    val expectedKind: MediaExpectedKind,
    val declaredContentType: MediaContentType? = null,
    val expectedLength: Long? = null,
    val maxBytesOverride: Long? = null,
)

/**
 * Parameters for acquiring a trusted, owner- and generation-bound staging lease for Rust
 * `BoundedMediaDestination::StagedFile`.
 *
 * UI and JNI callers NEVER supply raw filesystem paths; the cache allocates trusted paths
 * strictly inside `noBackupFilesDir/.../gen_<generation>/` and accounts for [reservedMaxBytes]
 * in the shared quota budget.
 */
data class MediaStagingLeaseRequest(
    val epoch: LifecycleEpoch,
    val generation: AccountGeneration,
    val assetKey: TrustedMediaAssetKey,
    val expectedKind: MediaExpectedKind,
    val declaredContentType: MediaContentType? = null,
    val expectedLength: Long? = null,
    val maxBytesOverride: Long? = null,
)

/**
 * Trusted staging paths allocated inside the active generation's private no-backup namespace.
 *
 * Intended strictly for the trusted JNI/Rust `StagedFile` bridge — never exposed to UI.
 */
class TrustedStagedPaths internal constructor(
    val tempPath: java.nio.file.Path,
    val finalPath: java.nio.file.Path,
) {
    override fun toString(): String = "TrustedStagedPaths([REDACTED])"
}

/**
 * Owner-, epoch-, and generation-bound staging lease for Rust `BoundedMediaDestination::StagedFile`.
 *
 * Enforces quota reservation, `NOFOLLOW_LINKS`, header magic/type/actual-length validation
 * (without buffering full originals in memory), Rust publish-permit handoff, and idempotent
 * release of only its own registered reservation.
 */
interface TrustedMediaStagingLease : AutoCloseable {
    val paths: TrustedStagedPaths

    /**
     * Validates the staged temp file on disk (size, `NOFOLLOW_LINKS`, 64-byte magic/type header),
     * enforces quotas, executes [publishUnderRustPermit] (or default atomic publish), fsyncs the
     * generation directory, and returns the bound [PublishedMediaEntry].
     */
    fun validateAndPublish(
        publishUnderRustPermit: ((tempPath: java.nio.file.Path, finalPath: java.nio.file.Path) -> Boolean)? = null,
    ): IntegrationResult<PublishedMediaEntry>

    fun abort()

    override fun close() {
        abort()
    }
}

/**
 * Opaque handle for an atomically published private media cache entry.
 *
 * Intentionally does NOT expose raw filesystem paths, `File` handles, SAF URIs, or native FDs.
 * Bound to [ownerIncarnation], [epoch], and [generation] so a handle from an older owner or
 * session can never be presented under a newer owner or session.
 */
data class PublishedMediaEntry(
    val epoch: LifecycleEpoch,
    val generation: AccountGeneration,
    val assetKey: TrustedMediaAssetKey,
    val actualLength: Long,
    val detectedMagic: MediaMagicKind,
    val declaredContentType: MediaContentType?,
    val ownerIncarnation: OwnerIncarnation = OwnerIncarnation(1L),
)

/**
 * Bounded, RAII-style streaming sink for writing a single media artifact into the private
 * generation-scoped cache.
 *
 * Calling [close] without a prior successful [commit] automatically aborts and deletes the
 * staging temp file.
 */
interface BoundedMediaSink : AutoCloseable {
    fun writeChunk(chunk: ByteArray): IntegrationResult<Unit>

    fun commit(): IntegrationResult<PublishedMediaEntry>

    fun abort()

    override fun close() {
        abort()
    }
}

/**
 * Epoch-fenced, no-follow presentation reader for committed private media cache entries.
 *
 * Never exposes native file descriptors, raw filesystem paths, or SAF/export handles.
 */
interface MediaPresentationReader {
    fun readVerifiedBytes(
        entry: PublishedMediaEntry,
        expectedEpoch: LifecycleEpoch,
        maxReadBytes: Int,
    ): IntegrationResult<ByteArray>

    fun readVerifiedChunks(
        entry: PublishedMediaEntry,
        expectedEpoch: LifecycleEpoch,
        chunkSize: Int,
        consumer: (ByteArray, Int) -> Unit,
    ): IntegrationResult<Long>
}
