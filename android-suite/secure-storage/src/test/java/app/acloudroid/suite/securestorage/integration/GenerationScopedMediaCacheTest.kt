package app.acloudroid.suite.securestorage.integration

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files

/**
 * Security, quota, validation, no-follow, orphan-cleanup, and static boundary tests for
 * [GenerationScopedMediaCache], [MediaContentValidator], and [TrustedMediaAssetKey].
 */
class GenerationScopedMediaCacheTest {
    @get:Rule
    val tempFolder: TemporaryFolder = TemporaryFolder()

    private class FakeOracle(
        @Volatile var current: LifecycleGateSnapshot,
    ) : EpochLivenessOracle {
        override fun currentSnapshot(): LifecycleGateSnapshot = current
    }

    private fun activeOracle(epoch: Long = 10L, generation: Long = 1L): FakeOracle =
        FakeOracle(
            LifecycleGateSnapshot(
                state = LifecycleGateState.ACTIVE_SESSION,
                epoch = LifecycleEpoch(epoch),
                activeGeneration = AccountGeneration(generation),
            ),
        )

    private fun pngBytes(size: Int = 64): ByteArray {
        val out = ByteArray(size.coerceAtLeast(16))
        val hdr = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        System.arraycopy(hdr, 0, out, 0, hdr.size)
        return out
    }

    private fun jpegBytes(size: Int = 64): ByteArray {
        val out = ByteArray(size.coerceAtLeast(16))
        out[0] = 0xFF.toByte()
        out[1] = 0xD8.toByte()
        out[2] = 0xFF.toByte()
        out[3] = 0xE0.toByte()
        return out
    }

    private fun mp4Bytes(size: Int = 64): ByteArray {
        val out = ByteArray(size.coerceAtLeast(16))
        out[4] = 'f'.code.toByte()
        out[5] = 't'.code.toByte()
        out[6] = 'y'.code.toByte()
        out[7] = 'p'.code.toByte()
        out[8] = 'i'.code.toByte()
        out[9] = 's'.code.toByte()
        out[10] = 'o'.code.toByte()
        out[11] = 'm'.code.toByte()
        return out
    }

    @Test
    fun trustedMediaAssetKeyRejectsTraversalAndUsesHashedStorageName() {
        assertNull(TrustedMediaAssetKey.create("", MediaVariantKind.THUMBNAIL))
        assertNull(TrustedMediaAssetKey.create("../escape", MediaVariantKind.THUMBNAIL))
        assertNull(TrustedMediaAssetKey.create("a/b", MediaVariantKind.THUMBNAIL))
        assertNull(TrustedMediaAssetKey.create("a\\b", MediaVariantKind.THUMBNAIL))
        assertNull(TrustedMediaAssetKey.create("photo.jpg", MediaVariantKind.THUMBNAIL))
        assertNull(TrustedMediaAssetKey.create("a".repeat(65), MediaVariantKind.THUMBNAIL))
        assertNull(TrustedMediaAssetKey.create("bad\u0000id", MediaVariantKind.THUMBNAIL))

        val valid = TrustedMediaAssetKey.create("CPLAsset_123-abc", MediaVariantKind.THUMBNAIL)
        assertNotNull(valid)
        assertFalse(valid!!.safeStorageFileName.contains("CPLAsset"))
        assertTrue(valid.safeStorageFileName.endsWith(".thumb.med"))
        assertFalse(valid.toString().contains("CPLAsset_123-abc"))
    }

    @Test
    fun stagedAndPublishedPathsAreStrictlyIsolatedPerGenerationInsidePrivateRoot() {
        val root = tempFolder.newFolder()
        val oracle = activeOracle(epoch = 10L, generation = 1L)
        val cache = GenerationScopedMediaCache(
            namespaceId = "gen-iso-cache",
            cacheRootDir = root,
            livenessOracle = oracle,
        )
        val sharedToken = TrustedMediaAssetKey.create("same_asset_id", MediaVariantKind.THUMBNAIL)!!
        val dataGen1 = pngBytes(64)
        val dataGen2 = jpegBytes(80)

        // Generation 1 publishes inside root/gen_1/<sha256>.thumb.med
        val entry1 = cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(10L),
                generation = AccountGeneration(1L),
                assetKey = sharedToken,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                declaredContentType = MediaContentType.IMAGE_PNG,
            ),
        ).getOrNull()!!.use { sink ->
            assertTrue(sink.writeChunk(dataGen1).isSuccess)
            sink.commit().getOrNull()!!
        }

        // Switch to Generation 2 (new epoch) and publish identical assetToken inside root/gen_2/
        oracle.current = LifecycleGateSnapshot(
            state = LifecycleGateState.ACTIVE_SESSION,
            epoch = LifecycleEpoch(11L),
            activeGeneration = AccountGeneration(2L),
        )
        val entry2 = cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(11L),
                generation = AccountGeneration(2L),
                assetKey = sharedToken,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                declaredContentType = MediaContentType.IMAGE_JPEG,
            ),
        ).getOrNull()!!.use { sink ->
            assertTrue(sink.writeChunk(dataGen2).isSuccess)
            sink.commit().getOrNull()!!
        }

        val gen1File = File(File(root, "gen_1"), sharedToken.safeStorageFileName)
        val gen2File = File(File(root, "gen_2"), sharedToken.safeStorageFileName)
        assertTrue(gen1File.isFile)
        assertTrue(gen2File.isFile)
        assertEquals(64L, gen1File.length())
        assertEquals(80L, gen2File.length())

        // Presentation of gen_1 entry is blocked under epoch 11, while gen_2 reads its own isolated bytes.
        assertEquals(
            IntegrationResult.Failure(IntegrationErrorCode.STALE_EPOCH),
            cache.readVerifiedBytes(entry1, LifecycleEpoch(10L), 1024),
        )
        assertArrayEquals(
            dataGen2,
            cache.readVerifiedBytes(entry2, LifecycleEpoch(11L), 1024).getOrNull(),
        )
    }

    @Test
    fun boundedChunksRejectOversizedChunkAndOversizedEntryAndCleanStagingTemp() {
        val root = tempFolder.newFolder()
        val oracle = activeOracle(epoch = 2L, generation = 5L)
        val cache = GenerationScopedMediaCache(
            namespaceId = "test-cache",
            cacheRootDir = root,
            livenessOracle = oracle,
            quota = MediaQuotaConfig(
                maxChunkBytes = 32,
                maxThumbnailBytes = 48,
                maxFullMediaBytes = 128,
                maxGenerationTotalBytes = 256,
                maxGenerationFileCount = 10,
                maxTotalCacheBytes = 256,
            ),
        )
        val key = TrustedMediaAssetKey.create("chunk-test", MediaVariantKind.THUMBNAIL)!!

        // Oversized single chunk -> CHUNK_LIMIT_EXCEEDED and temp file removed.
        cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(2L),
                generation = AccountGeneration(5L),
                assetKey = key,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
            ),
        ).getOrNull()!!.use { sink ->
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CHUNK_LIMIT_EXCEEDED),
                sink.writeChunk(pngBytes(33)),
            )
        }
        assertEquals(0, File(root, "gen_5").listFiles()?.size ?: 0)

        // Cumulative bytes exceeding maxThumbnailBytes -> QUOTA_EXCEEDED and temp removed.
        cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(2L),
                generation = AccountGeneration(5L),
                assetKey = key,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
            ),
        ).getOrNull()!!.use { sink ->
            assertEquals(IntegrationResult.Success(Unit), sink.writeChunk(pngBytes(32)))
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED),
                sink.writeChunk(ByteArray(20)),
            )
        }
        assertEquals(0, File(root, "gen_5").listFiles()?.size ?: 0)
    }

    @Test
    fun contentValidationChecksActualLengthDeclaredTypeHtmlRejectionAndPreviewMagic() {
        val root = tempFolder.newFolder()
        val oracle = activeOracle(epoch = 3L, generation = 1L)
        val cache = GenerationScopedMediaCache(
            namespaceId = "test-cache",
            cacheRootDir = root,
            livenessOracle = oracle,
        )
        val key = TrustedMediaAssetKey.create("validation-asset", MediaVariantKind.THUMBNAIL)!!

        // 1) HTML error payload rejected immediately on first chunk.
        cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(3L),
                generation = AccountGeneration(1L),
                assetKey = key,
                expectedKind = MediaExpectedKind.ANY_SUPPORTED_MEDIA,
            ),
        ).getOrNull()!!.use { sink ->
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED),
                sink.writeChunk("  <!DOCTYPE html><html>Error</html>".toByteArray(Charsets.UTF_8)),
            )
        }

        // 2) ISO BMFF video bytes rejected for PREVIEW_IMAGE thumbnail.
        cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(3L),
                generation = AccountGeneration(1L),
                assetKey = key,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
            ),
        ).getOrNull()!!.use { sink ->
            assertEquals(IntegrationResult.Success(Unit), sink.writeChunk(mp4Bytes(64)))
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED),
                sink.commit(),
            )
        }

        // 3) JPEG payload with declared IMAGE_PNG rejected at commit.
        cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(3L),
                generation = AccountGeneration(1L),
                assetKey = key,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                declaredContentType = MediaContentType.IMAGE_PNG,
            ),
        ).getOrNull()!!.use { sink ->
            assertEquals(IntegrationResult.Success(Unit), sink.writeChunk(jpegBytes(64)))
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED),
                sink.commit(),
            )
        }

        // 4) Actual length shorter than expectedLength rejected at commit.
        cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(3L),
                generation = AccountGeneration(1L),
                assetKey = key,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                declaredContentType = MediaContentType.IMAGE_PNG,
                expectedLength = 100L,
            ),
        ).getOrNull()!!.use { sink ->
            assertEquals(IntegrationResult.Success(Unit), sink.writeChunk(pngBytes(64)))
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.CONTENT_VALIDATION_FAILED),
                sink.commit(),
            )
        }

        // 5) Valid MP4 with ANY_SUPPORTED_MEDIA + VIDEO_MP4 + exact length succeeds and reads back.
        val mp4 = mp4Bytes(96)
        val vidKey = TrustedMediaAssetKey.create("video-asset", MediaVariantKind.ORIGINAL)!!
        val published = cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(3L),
                generation = AccountGeneration(1L),
                assetKey = vidKey,
                expectedKind = MediaExpectedKind.ANY_SUPPORTED_MEDIA,
                declaredContentType = MediaContentType.VIDEO_MP4,
                expectedLength = mp4.size.toLong(),
            ),
        ).getOrNull()!!.use { sink ->
            assertEquals(IntegrationResult.Success(Unit), sink.writeChunk(mp4.copyOfRange(0, 40)))
            assertEquals(IntegrationResult.Success(Unit), sink.writeChunk(mp4.copyOfRange(40, 96)))
            sink.commit().getOrNull()!!
        }
        assertEquals(MediaMagicKind.ISO_BMFF, published.detectedMagic)
        assertEquals(96L, published.actualLength)

        val readBack = cache.readVerifiedBytes(published, LifecycleEpoch(3L), 1024)
        assertTrue(readBack.isSuccess)
        assertArrayEquals(mp4, readBack.getOrNull())
    }

    @Test
    fun quotasEvictOldestWithinSameGenerationAndFailClosedWhenEvictionFails() {
        val root = tempFolder.newFolder()
        val oracle = activeOracle(epoch = 4L, generation = 7L)
        val fileOps = FaultInjectingMediaCacheFileOps()
        val cache = GenerationScopedMediaCache(
            namespaceId = "quota-cache",
            cacheRootDir = root,
            livenessOracle = oracle,
            quota = MediaQuotaConfig(
                maxChunkBytes = 128,
                maxThumbnailBytes = 64,
                maxFullMediaBytes = 64,
                maxGenerationTotalBytes = 128,
                maxGenerationFileCount = 2,
                maxTotalCacheBytes = 128,
            ),
            fileOps = fileOps,
        )

        fun put(token: String): IntegrationResult<PublishedMediaEntry> {
            val key = TrustedMediaAssetKey.create(token, MediaVariantKind.THUMBNAIL)!!
            val data = pngBytes(64)
            return cache.openSink(
                MediaWriteRequest(
                    epoch = LifecycleEpoch(4L),
                    generation = AccountGeneration(7L),
                    assetKey = key,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                    expectedLength = 64L,
                ),
            ).getOrNull()!!.use { sink ->
                val writeRes = sink.writeChunk(data)
                if (writeRes is IntegrationResult.Failure) {
                    return writeRes
                }
                sink.commit()
            }
        }

        assertTrue(put("item-1").isSuccess)
        assertTrue(put("item-2").isSuccess)
        assertEquals(2, cache.committedFileCountForGeneration(AccountGeneration(7L)))

        // 3rd item evicts oldest to stay within maxGenerationTotalBytes=128 & maxGenerationFileCount=2.
        assertTrue(put("item-3").isSuccess)
        assertEquals(2, cache.committedFileCountForGeneration(AccountGeneration(7L)))

        // If eviction delete fails -> fails closed with QUOTA_EXCEEDED without exceeding budget.
        fileOps.failNextDelete = true
        assertEquals(IntegrationResult.Failure(IntegrationErrorCode.QUOTA_EXCEEDED), put("item-4"))
        assertEquals(2, cache.committedFileCountForGeneration(AccountGeneration(7L)))
    }

    @Test
    fun noFollowRejectsSymlinksAtRootGenerationDirAndTargetFile() {
        val outsideDir = tempFolder.newFolder()
        val outsideSecret = File(outsideDir, "outside.bin").apply { writeBytes(pngBytes(64)) }

        val root = tempFolder.newFolder()
        val oracle = activeOracle(epoch = 5L, generation = 1L)
        val cache = GenerationScopedMediaCache(
            namespaceId = "nofollow-cache",
            cacheRootDir = root,
            livenessOracle = oracle,
        )
        val key = TrustedMediaAssetKey.create("symlink-target", MediaVariantKind.THUMBNAIL)!!

        // Symlink as generation directory -> rejected fail-closed.
        val genLink = File(root, "gen_1").toPath()
        Files.createSymbolicLink(genLink, outsideDir.toPath())
        assertEquals(
            IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED),
            cache.openSink(
                MediaWriteRequest(
                    epoch = LifecycleEpoch(5L),
                    generation = AccountGeneration(1L),
                    assetKey = key,
                    expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
                ),
            ),
        )
        Files.delete(genLink)

        // Symlink at target committed file path -> rejected immediately on writeChunk (before any disk write),
        // also rejected on commit if planted after writeChunk, and rejected on presentation read.
        val genDir = File(root, "gen_1").apply { mkdirs() }
        val targetLink = File(genDir, key.safeStorageFileName).toPath()
        Files.createSymbolicLink(targetLink, outsideSecret.toPath())

        cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(5L),
                generation = AccountGeneration(1L),
                assetKey = key,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
            ),
        ).getOrNull()!!.use { sink ->
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED),
                sink.writeChunk(pngBytes(64)),
            )
        }

        // Also verify commit()-time NOFOLLOW rejection if a symlink is planted after writeChunk completes.
        Files.delete(targetLink)
        cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(5L),
                generation = AccountGeneration(1L),
                assetKey = key,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
            ),
        ).getOrNull()!!.use { sink ->
            assertTrue(sink.writeChunk(pngBytes(64)).isSuccess)
            Files.createSymbolicLink(targetLink, outsideSecret.toPath())
            assertEquals(
                IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED),
                sink.commit(),
            )
        }

        val fakeEntry = PublishedMediaEntry(
            epoch = LifecycleEpoch(5L),
            generation = AccountGeneration(1L),
            assetKey = key,
            actualLength = 64L,
            detectedMagic = MediaMagicKind.PNG,
            declaredContentType = MediaContentType.IMAGE_PNG,
            ownerIncarnation = cache.currentOwnerIncarnationForTest(),
        )
        assertEquals(
            IntegrationResult.Failure(IntegrationErrorCode.SYMLINK_OR_NON_REGULAR_REJECTED),
            cache.readVerifiedBytes(fakeEntry, LifecycleEpoch(5L), 1024),
        )
    }

    @Test
    fun sweepOrphansRemovesAbandonedTempsAndStaleGenerationsWhilePreservingActiveSink() {
        val root = tempFolder.newFolder()
        val oracle = activeOracle(epoch = 6L, generation = 3L)
        val cache = GenerationScopedMediaCache(
            namespaceId = "orphan-cache",
            cacheRootDir = root,
            livenessOracle = oracle,
        )
        val key = TrustedMediaAssetKey.create("active-write", MediaVariantKind.THUMBNAIL)!!
        val activeSink = cache.openSink(
            MediaWriteRequest(
                epoch = LifecycleEpoch(6L),
                generation = AccountGeneration(3L),
                assetKey = key,
                expectedKind = MediaExpectedKind.PREVIEW_IMAGE,
            ),
        ).getOrNull()!!

        try {
            val activeGenDir = File(root, "gen_3")
            val orphanTemp = File(activeGenDir, ".tmp.abandoned-1234.part").apply { writeBytes(ByteArray(8)) }
            val staleGenDir = File(root, "gen_1").apply { mkdirs() }
            File(staleGenDir, "stale.med").writeBytes(pngBytes(32))

            val swept = cache.sweepOrphans(LifecycleEpoch(6L), AccountGeneration(3L))
            assertEquals(IntegrationResult.Success(2), swept)
            assertFalse(orphanTemp.exists())
            assertFalse(staleGenDir.exists())

            // Active sink's temp file was preserved and can still commit cleanly!
            assertTrue(activeSink.writeChunk(pngBytes(64)).isSuccess)
            assertTrue(activeSink.commit().isSuccess)
        } finally {
            activeSink.close()
        }
    }

    @Test
    fun integrationProductionSourcesForbidSafExportNativeFdLoggingAndCloudMutations() {
        val integrationDir = locateIntegrationMainDir()
        assertTrue("Expected integration main dir at $integrationDir", integrationDir.isDirectory)
        val files = integrationDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        assertTrue("Expected Kotlin files in $integrationDir", files.isNotEmpty())

        val forbidden = listOf(
            "DocumentsContract",
            "CreateDocument",
            "ContentResolver",
            "ParcelFileDescriptor",
            "FileDescriptor",
            "records/modify",
            "android.util.Log",
            "println(",
            "printStackTrace(",
            "java.net.",
            "javax.net.",
            "http://",
            "https://",
        )
        for (file in files) {
            val text = file.readText(Charsets.UTF_8)
            for (marker in forbidden) {
                assertFalse("${file.name} must not contain forbidden marker '$marker'", text.contains(marker))
            }
        }
    }

    private fun locateIntegrationMainDir(): File {
        val rel = "src/main/java/app/acloudroid/suite/securestorage/integration"
        val direct = File(rel)
        if (direct.exists()) return direct
        val fromSuite = File("secure-storage", rel)
        if (fromSuite.exists()) return fromSuite
        return File("android-suite/secure-storage", rel)
    }
}
