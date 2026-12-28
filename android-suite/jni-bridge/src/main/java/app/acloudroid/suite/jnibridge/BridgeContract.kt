package app.acloudroid.suite.jnibridge

/**
 * Shared ABI constants and hard wire bounds matching Rust `icloud-jni`.
 */
object BridgeConstants {
    const val JNI_ABI_MAJOR: Int = 1
    const val JNI_ABI_MINOR: Int = 0
    const val DTO_SCHEMA_VERSION: Int = 1

    const val MAX_DTO_JSON_BYTES: Int = 1_048_576 // 1 MiB
    const val MAX_SECRET_BYTES: Int = 16 * 1024
    const val MAX_APPLE_ID_BYTES: Int = 1_024
    const val MAX_PASSWORD_BYTES: Int = 4_096
    const val MAX_VERIFICATION_CODE_BYTES: Int = 64
    const val MAX_DSID_BYTES: Int = 64
    const val MAX_CLIENT_ID_BYTES: Int = 64
    const val MAX_ARTIFACT_KEY_LEN: Int = 64

    const val DEFAULT_MAX_CONCURRENT_OPS: Int = 32
    const val MAX_CONFIGURABLE_CONCURRENT_OPS: Int = 64
    const val DEFAULT_MAX_MEDIA_HANDLES: Int = 4_096
    const val MAX_CONFIGURABLE_MEDIA_HANDLES: Int = 32_768
}

/**
 * Best-effort zeroizable container for transient secrets (Apple ID, password, 2FA code,
 * DSID, cookie header) crossing the JNI boundary as separate bounded `ByteArray`s.
 *
 * Managed-memory note: `ByteArray.fill(0)` on JVM/ART is best-effort defense-in-depth,
 * not a cryptographic erasure guarantee (compacting GCs may retain prior copies).
 */
class ZeroizableBytes private constructor(
    private var buffer: ByteArray?,
) : AutoCloseable {
    @Synchronized
    fun <R> useCopy(block: (ByteArray) -> R): R {
        val current = buffer ?: throw IllegalStateException("ZeroizableBytes is closed")
        val copy = current.copyOf()
        return try {
            block(copy)
        } finally {
            copy.fill(0)
        }
    }

    @Synchronized
    fun size(): Int {
        val current = buffer ?: throw IllegalStateException("ZeroizableBytes is closed")
        return current.size
    }

    @Synchronized
    fun isClosed(): Boolean = buffer == null

    @Synchronized
    override fun close() {
        buffer?.fill(0)
        buffer = null
    }

    override fun toString(): String = "ZeroizableBytes([REDACTED])"

    companion object {
        fun copyOf(source: ByteArray): ZeroizableBytes = ZeroizableBytes(source.copyOf())

        fun fromUtf8CharsAndWipe(chars: CharArray): ZeroizableBytes {
            val bytes = ByteArray(chars.size * 4)
            var outLen = 0
            try {
                // Encode UTF-8 without creating an immutable String copy.
                var i = 0
                while (i < chars.size) {
                    val c = chars[i].code
                    if (c < 0x80) {
                        bytes[outLen++] = c.toByte()
                    } else if (c < 0x800) {
                        bytes[outLen++] = (0xC0 or (c shr 6)).toByte()
                        bytes[outLen++] = (0x80 or (c and 0x3F)).toByte()
                    } else if (c in 0xD800..0xDBFF && i + 1 < chars.size && chars[i + 1].code in 0xDC00..0xDFFF) {
                        val low = chars[++i].code
                        val cp = 0x10000 + (((c - 0xD800) shl 10) or (low - 0xDC00))
                        bytes[outLen++] = (0xF0 or (cp shr 18)).toByte()
                        bytes[outLen++] = (0x80 or ((cp shr 12) and 0x3F)).toByte()
                        bytes[outLen++] = (0x80 or ((cp shr 6) and 0x3F)).toByte()
                        bytes[outLen++] = (0x80 or (cp and 0x3F)).toByte()
                    } else {
                        bytes[outLen++] = (0xE0 or (c shr 12)).toByte()
                        bytes[outLen++] = (0x80 or ((c shr 6) and 0x3F)).toByte()
                        bytes[outLen++] = (0x80 or (c and 0x3F)).toByte()
                    }
                    i++
                }
                val trimmed = bytes.copyOf(outLen)
                return ZeroizableBytes(trimmed)
            } finally {
                bytes.fill(0)
                chars.fill('\u0000')
            }
        }
    }
}

enum class BridgeRegion(val wireName: String, val wireCode: Int) {
    GLOBAL("GLOBAL", 0x01),
    MAINLAND_CHINA("MAINLAND_CHINA", 0x02);

    companion object {
        fun fromWireName(raw: String): BridgeRegion? = when (raw) {
            GLOBAL.wireName -> GLOBAL
            MAINLAND_CHINA.wireName -> MAINLAND_CHINA
            else -> null
        }

        fun fromWireCode(code: Int): BridgeRegion? = when (code) {
            GLOBAL.wireCode -> GLOBAL
            MAINLAND_CHINA.wireCode -> MAINLAND_CHINA
            else -> null
        }
    }
}

enum class SessionStateKind(val wireName: String) {
    SIGNED_OUT("SIGNED_OUT"),
    ACTIVE("ACTIVE"),
    EXPIRED("EXPIRED"),
    LOGGED_OUT("LOGGED_OUT"),
    CLEANUP_PENDING("CLEANUP_PENDING");

    companion object {
        fun fromWireName(raw: String): SessionStateKind? = entries.firstOrNull { it.wireName == raw }
    }
}

enum class RecoveryReason(val wireName: String) {
    HASHCASH_CHALLENGE("HASHCASH_CHALLENGE"),
    INTERACTIVE_CHALLENGE_GATE("INTERACTIVE_CHALLENGE_GATE"),
    UNSUPPORTED_PROTOCOL("UNSUPPORTED_PROTOCOL"),
    INCOMPLETE_CHALLENGE("INCOMPLETE_CHALLENGE"),
    SERVER_REQUESTED_WEB_AUTH("SERVER_REQUESTED_WEB_AUTH");

    companion object {
        fun fromWireName(raw: String): RecoveryReason? = entries.firstOrNull { it.wireName == raw }
    }
}

enum class MediaVariant(val wireName: String) {
    THUMBNAIL("THUMBNAIL"),
    MEDIUM("MEDIUM"),
    ORIGINAL("ORIGINAL"),
    VIDEO_COMPLEMENT("VIDEO_COMPLEMENT");

    companion object {
        fun fromWireName(raw: String): MediaVariant? = entries.firstOrNull { it.wireName == raw }
    }
}

enum class MediaType(val wireName: String) {
    IMAGE("IMAGE"),
    VIDEO("VIDEO"),
    LIVE_PHOTO("LIVE_PHOTO"),
    UNKNOWN("UNKNOWN");

    companion object {
        fun fromWireName(raw: String): MediaType? = entries.firstOrNull { it.wireName == raw }
    }
}

enum class BinaryMetadataStatus(val wireName: String) {
    ABSENT("ABSENT"),
    DEFERRED_UNPARSED("DEFERRED_UNPARSED");

    companion object {
        fun fromWireName(raw: String): BinaryMetadataStatus? =
            entries.firstOrNull { it.wireName == raw }
    }
}

enum class MediaSizeClass(val wireName: String) {
    THUMBNAIL("THUMBNAIL"),
    FULL_MEDIA("FULL_MEDIA"),
}

enum class ExpectedMediaKind(val wireName: String) {
    ANY_SUPPORTED_MEDIA("ANY_SUPPORTED_MEDIA"),
    PREVIEW_IMAGE("PREVIEW_IMAGE"),
}

enum class MediaMagic(val wireName: String) {
    JPEG("JPEG"),
    PNG("PNG"),
    GIF("GIF"),
    WEB_P("WEB_P"),
    ISO_BMFF("ISO_BMFF");

    companion object {
        fun fromWireName(raw: String): MediaMagic? = entries.firstOrNull { it.wireName == raw }
    }
}

/**
 * Opaque bridge owner handle. Never reused after `close()`.
 */
data class BridgeOwnerHandle(val ownerId: Long)

/**
 * Opaque operation handle bound to `(ownerId, opId)` for cooperative cancellation.
 */
data class OperationHandle(val ownerId: Long, val opId: Long)

/**
 * Opaque 2FA attempt handle bound to `(ownerId, attemptId, sessionGeneration)`.
 */
data class AuthAttemptHandle(
    val ownerId: Long,
    val attemptId: Long,
    val sessionGeneration: Long,
)

/**
 * Opaque media handle bound to `(ownerId, generation, tokenId, variant)`.
 * Never contains a raw URL, token, cookie, header, or DSID.
 */
data class OpaqueMediaHandle(
    val ownerId: Long,
    val generation: Long,
    val tokenId: Long,
    val variant: MediaVariant,
)

data class AbiHandshakeResult(
    val abiMajor: Int,
    val abiMinor: Int,
    val dtoSchemaVersion: Int,
    val maxDtoBytes: Int,
    val maxSecretBytes: Int,
    val maxConcurrentOps: Int,
    val compatible: Boolean,
)

data class SessionSummary(
    val state: SessionStateKind,
    val region: BridgeRegion,
    val generation: Long,
    val hasAuthToken: Boolean,
    val hasHsaTrust: Boolean,
    val hasCloudKitPcs: Boolean,
    val hasCkDatabaseEndpoint: Boolean,
    val hasDriveEndpoint: Boolean,
    val hasDocsEndpoint: Boolean,
    val hasCalendarEndpoint: Boolean,
    val hasContactsEndpoint: Boolean,
    val hasPhotosUploadEndpoint: Boolean,
)

data class SessionStatus(
    val ownerId: Long,
    val summary: SessionSummary,
    val authInProgress: Boolean,
)

data class TrustedPhone(
    val id: Int,
    val maskedNumber: String,
    val pushMode: String?,
) {
    override fun toString(): String =
        "TrustedPhone(id=$id, maskedNumber=[REDACTED], pushMode=$pushMode)"
}

data class SecondFactorChallenge(
    val smsOnly: Boolean,
    val trustedPhones: List<TrustedPhone>,
)

sealed interface VerificationMethod {
    data object TrustedDevice : VerificationMethod
    data class Sms(val phoneId: Int) : VerificationMethod
}

sealed interface SignInOutcome {
    data class SecondFactorRequired(
        val attempt: AuthAttemptHandle,
        val challenge: SecondFactorChallenge,
    ) : SignInOutcome

    data class Authenticated(val status: SessionStatus) : SignInOutcome

    data class RecoveryRequired(val reason: RecoveryReason) : SignInOutcome
}

data class ZoneStatus(
    val zoneName: String,
    val syncToken: String?,
)

data class MasterPayload(
    val itemType: String?,
    val width: Int?,
    val height: Int?,
    val sizeBytes: Long?,
    val videoComplSizeBytes: Long?,
    val originalOrientation: Int?,
    val thumbHandle: OpaqueMediaHandle?,
    val medHandle: OpaqueMediaHandle?,
    val originalHandle: OpaqueMediaHandle?,
    val videoComplHandle: OpaqueMediaHandle?,
)

data class PhotoItem(
    val id: String,
    val masterId: String?,
    val filename: String,
    val assetDateMs: Long?,
    val addedDateMs: Long?,
    val isFavorite: Boolean,
    val isHidden: Boolean,
    val isDeleted: Boolean,
    val dateExpungedMs: Long?,
    val duration: Long?,
    val orientation: Int?,
    val mediaType: MediaType,
    val master: MasterPayload?,
    val recordChangeTag: String?,
    val facesMetadata: BinaryMetadataStatus,
    val locationMetadata: BinaryMetadataStatus,
) {
    override fun toString(): String =
        "PhotoItem(idLen=${id.length}, mediaType=$mediaType, filename=[REDACTED])"
}

data class PhotoPage(
    val ownerId: Long,
    val generation: Long,
    val photos: List<PhotoItem>,
    val deletedIds: List<String>,
    val continuationMarker: String?,
    val hasMore: Boolean,
    val syncToken: String?,
)

data class PhotoChangesPage(
    val ownerId: Long,
    val generation: Long,
    val photos: List<PhotoItem>,
    val deletedIds: List<String>,
    val syncToken: String?,
    val moreComing: Boolean,
)

data class RefreshedMediaHandles(
    val thumbHandle: OpaqueMediaHandle?,
    val medHandle: OpaqueMediaHandle?,
    val originalHandle: OpaqueMediaHandle?,
    val videoComplHandle: OpaqueMediaHandle?,
    val videoComplSizeBytes: Long?,
)

data class RecordError(
    val recordName: String,
    val serverErrorCode: String,
)

data class RefreshUrlsResult(
    val ownerId: Long,
    val generation: Long,
    val handles: Map<String, RefreshedMediaHandles>,
    val recordErrors: List<RecordError>,
)

data class Album(
    val id: String,
    val name: String,
    val kind: String,
    val rawKind: Long,
    val parentId: String?,
    val position: Long,
    val sortType: Long?,
    val sortAscending: Boolean,
    val importedByBundle: String?,
    val recordChangeTag: String?,
) {
    override fun toString(): String = "Album(idLen=${id.length}, name=[REDACTED], kind=$kind)"
}

data class AlbumRelation(
    val recordName: String,
    val albumId: String,
    val assetId: String,
    val position: Long,
    val isKeyAsset: Boolean,
    val recordChangeTag: String?,
)

data class AlbumAssetsPage(
    val ownerId: Long,
    val generation: Long,
    val photos: List<PhotoItem>,
    val relations: List<AlbumRelation>,
    val deletedIds: List<String>,
    val continuationMarker: String?,
    val hasMore: Boolean,
)

data class RecentlyDeletedIds(
    val deletedIds: List<String>,
    val pagesFetched: Int,
)

data class LibraryCounts(
    val counts: Map<String, Long>,
)

data class PaginationLimits(
    val maxPages: Int,
    val maxTrackedCursors: Int,
)

data class ByteRange(
    val start: Long,
    val endInclusive: Long? = null,
)

data class ContentRange(
    val start: Long,
    val endInclusive: Long,
    val totalLength: Long?,
)

/**
 * Media download request referencing an opaque [OpaqueMediaHandle] and a safe ASCII [artifactKey].
 *
 * UI/callers NEVER pass arbitrary filesystem paths; the trusted bridge layer constructs
 * generation-scoped `StagedFile` paths inside its configured `stagedMediaRoot` with no-follow
 * symlink checks.
 */
data class DownloadMediaRequest(
    val handle: OpaqueMediaHandle,
    val sizeClass: MediaSizeClass,
    val expectedKind: ExpectedMediaKind,
    val artifactKey: String,
    val range: ByteRange? = null,
    val maxBytesOverride: Long? = null,
) {
    override fun toString(): String =
        "DownloadMediaRequest(handle=$handle, sizeClass=$sizeClass, expectedKind=$expectedKind, artifactKey=[REDACTED])"
}

data class DownloadMediaResult(
    val ownerId: Long,
    val generation: Long,
    val artifactKey: String,
    val relativePath: String,
    val status: Int,
    val bytesWritten: Long,
    val contentType: String?,
    val contentRange: ContentRange?,
    val detectedMagic: MediaMagic?,
    val publishedToFile: Boolean,
)

enum class BridgeErrorCode(val wireName: String) {
    ABI_MISMATCH("ABI_MISMATCH"),
    HANDLE_CLOSED("HANDLE_CLOSED"),
    INVALID_HANDLE("INVALID_HANDLE"),
    STALE_ATTEMPT("STALE_ATTEMPT"),
    STALE_MEDIA_HANDLE("STALE_MEDIA_HANDLE"),
    QUEUE_FULL("QUEUE_FULL"),
    REENTRANCY_DENIED("REENTRANCY_DENIED"),
    MAIN_THREAD_BLOCKED("MAIN_THREAD_BLOCKED"),
    PAYLOAD_TOO_LARGE("PAYLOAD_TOO_LARGE"),
    INVALID_UTF8("INVALID_UTF8"),
    SCHEMA_VERSION_MISMATCH("SCHEMA_VERSION_MISMATCH"),
    INVALID_REQUEST("INVALID_REQUEST"),
    INTERNAL_PANIC("INTERNAL_PANIC"),
    CALLBACK_FAILED("CALLBACK_FAILED"),
    CANCELLED("CANCELLED"),
    AUTH_EXPIRED("AUTH_EXPIRED"),
    INVALID_CREDENTIALS("INVALID_CREDENTIALS"),
    INVALID_CODE("INVALID_CODE"),
    WEB_AUTH_REQUIRED("WEB_AUTH_REQUIRED"),
    ACCOUNT_LOCKED("ACCOUNT_LOCKED"),
    RATE_LIMITED("RATE_LIMITED"),
    NOT_FOUND("NOT_FOUND"),
    TIMEOUT("TIMEOUT"),
    NETWORK("NETWORK"),
    PARSE("PARSE"),
    ZONE_MISSING("ZONE_MISSING"),
    CONFLICT("CONFLICT"),
    QUOTA_EXCEEDED("QUOTA_EXCEEDED"),
    POLICY_VIOLATION("POLICY_VIOLATION"),
    CLEANUP_PENDING("CLEANUP_PENDING"),
    NOT_AUTHENTICATED("NOT_AUTHENTICATED"),
    SESSION_INVALIDATED("SESSION_INVALIDATED"),
    REGION_MISMATCH("REGION_MISMATCH"),
    PHOTOS_ENDPOINT_UNAVAILABLE("PHOTOS_ENDPOINT_UNAVAILABLE"),
    INVALID_ENDPOINT("INVALID_ENDPOINT"),
    SIGNED_URL_EXPIRED("SIGNED_URL_EXPIRED"),
    CDN_SERVICE_UNAVAILABLE("CDN_SERVICE_UNAVAILABLE"),
    INVALID_MEDIA_CONTENT("INVALID_MEDIA_CONTENT"),
    MEDIA_TOO_LARGE("MEDIA_TOO_LARGE"),
    MEDIA_SINK_FAILED("MEDIA_SINK_FAILED"),
    STORAGE_READ_FAILED("STORAGE_READ_FAILED"),
    STORAGE_WRITE_FAILED("STORAGE_WRITE_FAILED"),
    STORAGE_COMMIT_UNCERTAIN("STORAGE_COMMIT_UNCERTAIN"),
    STORAGE_CLEANUP_FAILED("STORAGE_CLEANUP_FAILED"),
    UNKNOWN("UNKNOWN");

    companion object {
        fun fromWireName(raw: String): BridgeErrorCode =
            entries.firstOrNull { it.wireName == raw } ?: UNKNOWN
    }
}

data class BridgeError(
    val code: BridgeErrorCode,
    val protocolCode: String,
    val message: String,
    val recoveryReason: RecoveryReason? = null,
    val shouldRefreshMediaHandles: Boolean = false,
    val shouldResetCursor: Boolean = false,
    val isRetryable: Boolean = false,
    val httpStatus: Int? = null,
    val retryAfterSecs: Long? = null,
) {
    companion object {
        fun local(code: BridgeErrorCode, message: String): BridgeError = BridgeError(
            code = code,
            protocolCode = when (code) {
                BridgeErrorCode.CANCELLED -> "CANCELLED"
                BridgeErrorCode.REENTRANCY_DENIED, BridgeErrorCode.CONFLICT -> "CONFLICT"
                else -> "UNKNOWN"
            },
            message = message,
            isRetryable = code == BridgeErrorCode.QUEUE_FULL,
        )
    }
}

/**
 * Typed bridge outcome preserving exact commit-point cancellation semantics.
 */
sealed interface BridgeResult<out T> {
    data class Success<T>(val value: T) : BridgeResult<T>

    /**
     * An irreversible local commit completed before or concurrently with cancellation.
     * Callers MUST consume [value] (or explicitly invoke `logout` / generation cleanup)
     * rather than discarding it as cancelled.
     */
    data class CommittedAfterCancel<T>(val value: T) : BridgeResult<T>

    data class Failure(val error: BridgeError) : BridgeResult<Nothing>
}
