package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.model.PhotosAlbum
import app.acloudroid.suite.photos.model.PhotosAuthAttemptHandle
import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosErrorCode
import app.acloudroid.suite.photos.model.PhotosLibrarySnapshot
import app.acloudroid.suite.photos.model.PhotosMediaHandle
import app.acloudroid.suite.photos.model.PhotosMediaItem
import app.acloudroid.suite.photos.model.PhotosMediaType
import app.acloudroid.suite.photos.model.PhotosMediaVariant
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.CRC32
import java.util.zip.Deflater
import kotlinx.coroutines.delay

/**
 * `offlineDebug`-only synthetic local Photos backend.
 *
 * Uses obviously synthetic IDs, generated local PNG bytes stored in the read-only sandbox cache,
 * opaque [PhotosAuthAttemptHandle] tracking, monotonic session generations, zero network calls,
 * and zero real account identifiers.
 */
class SyntheticDebugPhotosBackend(
    private val cache: PhotosSandboxCache,
    private val stepDelayMs: Long = 120L,
    private val slowStepDelayMs: Long = 600L,
) : PhotosBackendGateway {

    override val isSignInSupported: Boolean = true
    override val isDebugFixtureBackend: Boolean = true

    private val attemptCounter = AtomicLong(0L)
    private val generationCounter = AtomicLong(0L)
    private val stateLock = Any()

    private var pendingAttemptHandle: PhotosAuthAttemptHandle? = null
    private var pendingRegion: PhotosRegion? = null
    private var activeOwnerId: String? = null
    private var activeGeneration: Long? = null

    @Volatile
    private var scenario: PhotosDebugScenario = PhotosDebugScenario.Normal

    override fun setDebugScenario(scenario: PhotosDebugScenario) {
        this.scenario = scenario
    }

    override suspend fun beginSignIn(
        region: PhotosRegion,
        accountIdentifier: String,
        password: String,
    ): PhotosAuthStepResult {
        delay(stepDelayMs)
        if (accountIdentifier.isBlank() || password.isBlank()) {
            return PhotosAuthStepResult.Failure(PhotosErrorCode.InvalidCredentials)
        }
        if (scenario == PhotosDebugScenario.Offline) {
            return PhotosAuthStepResult.Failure(PhotosErrorCode.Offline)
        }
        val attemptNum = attemptCounter.incrementAndGet()
        val attemptHandle = PhotosAuthAttemptHandle(
            ownerId = SYNTHETIC_OWNER_ID,
            attemptId = "syn-attempt-$attemptNum",
            generation = generationCounter.get(),
        )
        synchronized(stateLock) {
            pendingAttemptHandle = attemptHandle
            pendingRegion = region
        }
        return PhotosAuthStepResult.TwoFactorChallenge(
            region = region,
            attemptHandle = attemptHandle,
        )
    }

    override suspend fun submitTwoFactorCode(
        region: PhotosRegion,
        attemptHandle: PhotosAuthAttemptHandle,
        code: String,
    ): PhotosAuthStepResult {
        delay(stepDelayMs)
        synchronized(stateLock) {
            if (pendingAttemptHandle != attemptHandle || pendingRegion != region) {
                return PhotosAuthStepResult.Failure(PhotosErrorCode.StaleAuthAttempt)
            }
        }
        if (code.trim() != SYNTHETIC_TWO_FACTOR_CODE) {
            return PhotosAuthStepResult.Failure(PhotosErrorCode.InvalidTwoFactorCode)
        }
        val generation = synchronized(stateLock) {
            if (pendingAttemptHandle != attemptHandle || pendingRegion != region) {
                return PhotosAuthStepResult.Failure(PhotosErrorCode.StaleAuthAttempt)
            }
            pendingAttemptHandle = null
            pendingRegion = null
            activeOwnerId = attemptHandle.ownerId
            generationCounter.incrementAndGet().also { activeGeneration = it }
        }
        return PhotosAuthStepResult.Authenticated(
            region = region,
            ownerId = attemptHandle.ownerId,
            generation = generation,
            displayLabel = null,
            isSyntheticFixture = true,
        )
    }

    override suspend fun cancelSignIn(attemptHandle: PhotosAuthAttemptHandle?) {
        synchronized(stateLock) {
            if (attemptHandle == null || pendingAttemptHandle == attemptHandle) {
                pendingAttemptHandle = null
                pendingRegion = null
            }
        }
    }

    override suspend fun signOut(
        expectedOwnerId: String?,
        expectedGeneration: Long?,
    ) {
        synchronized(stateLock) {
            val ownerMatches = expectedOwnerId == null || activeOwnerId == expectedOwnerId
            val genMatches = expectedGeneration == null || activeGeneration == expectedGeneration
            if (ownerMatches && genMatches) {
                activeOwnerId = null
                activeGeneration = null
            }
            pendingAttemptHandle = null
            pendingRegion = null
        }
    }

    override suspend fun loadLibrary(
        region: PhotosRegion,
        expectedOwnerId: String,
        expectedGeneration: Long,
        onProgress: (Float?) -> Unit,
    ): PhotosLibraryLoadResult {
        synchronized(stateLock) {
            if (activeOwnerId != expectedOwnerId || activeGeneration != expectedGeneration) {
                return PhotosLibraryLoadResult.StaleGeneration
            }
        }
        return when (scenario) {
            PhotosDebugScenario.Empty -> {
                delay(stepDelayMs)
                PhotosLibraryLoadResult.Empty
            }

            PhotosDebugScenario.Error -> {
                delay(stepDelayMs)
                PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
            }

            PhotosDebugScenario.Offline -> {
                delay(stepDelayMs)
                val snapshot = seedSyntheticLibrary(
                    ownerId = expectedOwnerId,
                    generation = expectedGeneration,
                    cacheSubsetOnly = true,
                )
                val cachedOnly = snapshot.copy(
                    items = snapshot.items.filter { cache.contains(it.cacheKey) },
                )
                PhotosLibraryLoadResult.Offline(
                    ownerId = expectedOwnerId,
                    generation = expectedGeneration,
                    cachedSnapshot = cachedOnly.takeIf { it.items.isNotEmpty() },
                )
            }

            PhotosDebugScenario.SlowLoad -> {
                val steps = 8
                for (step in 1..steps) {
                    onProgress(step.toFloat() / steps.toFloat())
                    delay(slowStepDelayMs)
                }
                PhotosLibraryLoadResult.Success(
                    ownerId = expectedOwnerId,
                    generation = expectedGeneration,
                    snapshot = seedSyntheticLibrary(
                        ownerId = expectedOwnerId,
                        generation = expectedGeneration,
                        cacheSubsetOnly = false,
                    ),
                )
            }

            PhotosDebugScenario.Normal -> {
                onProgress(0.35f)
                delay(stepDelayMs)
                val snapshot = seedSyntheticLibrary(
                    ownerId = expectedOwnerId,
                    generation = expectedGeneration,
                    cacheSubsetOnly = false,
                )
                onProgress(1f)
                PhotosLibraryLoadResult.Success(
                    ownerId = expectedOwnerId,
                    generation = expectedGeneration,
                    snapshot = snapshot,
                )
            }
        }
    }

    private fun seedSyntheticLibrary(
        ownerId: String,
        generation: Long,
        cacheSubsetOnly: Boolean,
    ): PhotosLibrarySnapshot {
        val items = syntheticMediaItems()
        items.forEachIndexed { index, item ->
            val shouldCache = if (cacheSubsetOnly) index < 2 else index != 4
            if (shouldCache && !cache.contains(item.cacheKey)) {
                val pngBytes = SyntheticPngEncoder.encodeSolidBlock(
                    width = 24,
                    height = 24,
                    seed = item.accentSeed,
                )
                cache.putReadOnly(item.cacheKey, pngBytes)
            }
        }
        val hydratedItems = items.map { item ->
            item.copy(
                mediaHandle = PhotosMediaHandle(
                    ownerId = ownerId,
                    generation = generation,
                    token = "syn-token-${item.id}",
                    variant = PhotosMediaVariant.Thumbnail,
                ),
                isCachedLocally = cache.contains(item.cacheKey),
            )
        }
        return PhotosLibrarySnapshot(
            items = hydratedItems,
            albums = syntheticAlbums(),
        )
    }

    companion object {
        const val SYNTHETIC_OWNER_ID: String = "syn-owner-offline-debug"
        const val SYNTHETIC_TWO_FACTOR_CODE: String = "123456"

        fun syntheticMediaItems(): List<PhotosMediaItem> = listOf(
            PhotosMediaItem(
                id = "syn-photo-001",
                displayName = "SYN_COASTAL_RIDGE_001.png",
                contentDescription = "Synthetic coastal ridge landscape photo",
                sectionId = "sec-2026-09",
                sectionTitle = "September 2026",
                capturedLabel = "2026-09-18 09:42",
                mediaType = PhotosMediaType.Photo,
                mimeType = "image/png",
                widthPx = 4032,
                heightPx = 3024,
                aspectRatio = 1f,
                cacheKey = "syn-photo-001.png",
                accentSeed = 1,
            ),
            PhotosMediaItem(
                id = "syn-photo-002",
                displayName = "SYN_STUDIO_PRISM_002.png",
                contentDescription = "Synthetic studio geometric prism photo",
                sectionId = "sec-2026-09",
                sectionTitle = "September 2026",
                capturedLabel = "2026-09-17 17:15",
                mediaType = PhotosMediaType.Photo,
                mimeType = "image/png",
                widthPx = 3024,
                heightPx = 4032,
                aspectRatio = 1f,
                cacheKey = "syn-photo-002.png",
                accentSeed = 2,
            ),
            PhotosMediaItem(
                id = "syn-video-003",
                displayName = "SYN_TIMELAPSE_CLOUDS_003.png",
                contentDescription = "Synthetic timelapse clouds video preview",
                sectionId = "sec-2026-09",
                sectionTitle = "September 2026",
                capturedLabel = "2026-09-12 06:30",
                mediaType = PhotosMediaType.Video,
                mimeType = "image/png",
                widthPx = 1920,
                heightPx = 1080,
                durationLabel = "0:24",
                aspectRatio = 1f,
                cacheKey = "syn-video-003.png",
                accentSeed = 3,
            ),
            PhotosMediaItem(
                id = "syn-photo-004",
                displayName = "SYN_BOTANICAL_ARCH_004.png",
                contentDescription = "Synthetic botanical courtyard photo",
                sectionId = "sec-2026-08",
                sectionTitle = "August 2026",
                capturedLabel = "2026-08-29 14:08",
                mediaType = PhotosMediaType.Photo,
                mimeType = "image/png",
                widthPx = 4032,
                heightPx = 3024,
                aspectRatio = 1f,
                cacheKey = "syn-photo-004.png",
                accentSeed = 4,
            ),
            PhotosMediaItem(
                id = "syn-photo-005",
                displayName = "SYN_REMOTE_ONLY_005.png",
                contentDescription = "Synthetic uncached remote photo placeholder",
                sectionId = "sec-2026-08",
                sectionTitle = "August 2026",
                capturedLabel = "2026-08-20 20:11",
                mediaType = PhotosMediaType.Photo,
                mimeType = "image/png",
                widthPx = 4032,
                heightPx = 3024,
                aspectRatio = 1f,
                cacheKey = "syn-photo-005.png",
                accentSeed = 5,
            ),
            PhotosMediaItem(
                id = "syn-video-006",
                displayName = "SYN_HARBOR_WALK_006.png",
                contentDescription = "Synthetic harbor walk video preview",
                sectionId = "sec-2026-08",
                sectionTitle = "August 2026",
                capturedLabel = "2026-08-11 18:55",
                mediaType = PhotosMediaType.Video,
                mimeType = "image/png",
                widthPx = 3840,
                heightPx = 2160,
                durationLabel = "1:12",
                aspectRatio = 1f,
                cacheKey = "syn-video-006.png",
                accentSeed = 6,
            ),
        )

        fun syntheticAlbums(): List<PhotosAlbum> = listOf(
            PhotosAlbum(
                id = "syn-album-recent",
                title = "Recent Synthetic",
                itemIds = listOf("syn-photo-001", "syn-photo-002", "syn-video-003"),
                isSystemCollection = true,
                coverAccentSeed = 1,
            ),
            PhotosAlbum(
                id = "syn-album-landscapes",
                title = "Field Studies",
                itemIds = listOf("syn-photo-001", "syn-photo-004", "syn-photo-005"),
                isSystemCollection = false,
                coverAccentSeed = 4,
            ),
            PhotosAlbum(
                id = "syn-album-clips",
                title = "Motion Clips",
                itemIds = listOf("syn-video-003", "syn-video-006"),
                isSystemCollection = true,
                coverAccentSeed = 3,
            ),
            PhotosAlbum(
                id = "syn-album-empty",
                title = "Empty Archive",
                itemIds = emptyList(),
                isSystemCollection = false,
                coverAccentSeed = 5,
            ),
        )
    }
}

/**
 * Pure JVM minimal PNG encoder for `offlineDebug` synthetic fixtures so local cache files are
 * genuine, valid PNG images with zero external image dependencies.
 */
internal object SyntheticPngEncoder {
    private val PNG_SIGNATURE = byteArrayOf(
        0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    )

    fun encodeSolidBlock(width: Int, height: Int, seed: Int): ByteArray {
        val baseR = ((seed * 53 + 42) % 160) + 40
        val baseG = ((seed * 97 + 74) % 150) + 55
        val baseB = ((seed * 131 + 110) % 130) + 95

        val raw = ByteArrayOutputStream()
        for (y in 0 until height) {
            raw.write(0) // PNG filter type 0 (None)
            for (x in 0 until width) {
                val gradient = ((x + y) * 3) % 40
                raw.write((baseR + gradient).coerceAtMost(255))
                raw.write((baseG + gradient / 2).coerceAtMost(255))
                raw.write((baseB + gradient / 3).coerceAtMost(255))
            }
        }
        val compressed = deflate(raw.toByteArray())

        val out = ByteArrayOutputStream()
        out.write(PNG_SIGNATURE)
        writeChunk(out, "IHDR", ihdrData(width, height))
        writeChunk(out, "IDAT", compressed)
        writeChunk(out, "IEND", ByteArray(0))
        return out.toByteArray()
    }

    private fun ihdrData(width: Int, height: Int): ByteArray {
        val out = ByteArrayOutputStream(13)
        writeInt(out, width)
        writeInt(out, height)
        out.write(8) // bit depth
        out.write(2) // color type: Truecolor RGB
        out.write(0) // compression
        out.write(0) // filter
        out.write(0) // interlace
        return out.toByteArray()
    }

    private fun deflate(input: ByteArray): ByteArray {
        val deflater = Deflater()
        deflater.setInput(input)
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(1024)
        while (!deflater.finished()) {
            val count = deflater.deflate(buffer)
            if (count > 0) out.write(buffer, 0, count)
        }
        deflater.end()
        return out.toByteArray()
    }

    private fun writeChunk(out: ByteArrayOutputStream, type: String, data: ByteArray) {
        val typeBytes = type.toByteArray(Charsets.US_ASCII)
        writeInt(out, data.size)
        out.write(typeBytes)
        out.write(data)
        val crc = CRC32()
        crc.update(typeBytes)
        crc.update(data)
        writeInt(out, crc.value.toInt())
    }

    private fun writeInt(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 24) and 0xFF)
        out.write((value ushr 16) and 0xFF)
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }
}
