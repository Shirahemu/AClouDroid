package app.acloudroid.suite.photos

import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import java.io.File
import java.io.IOException
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class PhotosSandboxCacheTest {

    private lateinit var tempDir: File

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("photos-sandbox-cache-test").toFile()
    }

    @After
    fun tearDown() {
        tempDir.walkBottomUp().forEach {
            it.setWritable(true, true)
            it.delete()
        }
    }

    @Test
    fun putReadOnlyStoresBytesAndMarksFileReadOnly() {
        val cache = PhotosSandboxCache(tempDir)
        val payload = byteArrayOf(1, 2, 3, 4, 5)

        val stored = cache.putReadOnly("syn-photo-001.png", payload)

        assertTrue(stored.isFile)
        assertFalse("Cached file must be marked read-only", stored.canWrite())
        assertTrue(cache.contains("syn-photo-001.png"))
        assertArrayEquals(payload, cache.openReadOnlyBytes("syn-photo-001.png"))
        assertEquals(1, cache.stats().fileCount)
        assertEquals(5L, cache.stats().totalBytes)
    }

    @Test
    fun rejectsTraversalAndInvalidCacheKeys() {
        val cache = PhotosSandboxCache(tempDir)
        val invalidKeys = listOf("", " ", "../outside.png", "a/b.png", "a\\b.png", ".hidden", "foo..bar")

        invalidKeys.forEach { key ->
            assertFalse("Key '$key' must be rejected", PhotosSandboxCache.isValidCacheKey(key))
            val failed = runCatching { cache.putReadOnly(key, byteArrayOf(9)) }.isFailure
            assertTrue("putReadOnly must fail for key '$key'", failed)
            assertNull(cache.getReadOnlyFile(key))
        }
    }

    @Test
    fun enforcesEntryAndTotalByteBudgetsWithEviction() {
        val cache = PhotosSandboxCache(
            cacheRootDir = tempDir,
            maxTotalBytes = 10L,
            maxEntryBytes = 6L,
        )

        assertTrue(runCatching { cache.putReadOnly("too-big.png", ByteArray(7)) }.isFailure)

        val first = cache.putReadOnly("item-1.png", ByteArray(6) { 1 })
        first.setLastModified(1_000L)
        cache.putReadOnly("item-2.png", ByteArray(6) { 2 })

        assertFalse("Oldest entry should be evicted to respect maxTotalBytes", cache.contains("item-1.png"))
        assertTrue(cache.contains("item-2.png"))
        assertEquals(1, cache.stats().fileCount)
        assertEquals(6L, cache.stats().totalBytes)
    }

    @Test
    fun abortsPutWhenEvictionFailsAndNeverExceedsBudget() {
        var allowDelete = true
        val cache = PhotosSandboxCache(
            cacheRootDir = tempDir,
            maxTotalBytes = 10L,
            maxEntryBytes = 6L,
            deleteFile = { file ->
                if (!allowDelete) {
                    false
                } else {
                    file.setWritable(true, true)
                    file.delete()
                }
            },
        )

        cache.putReadOnly("item-1.png", ByteArray(6) { 1 })
        allowDelete = false

        val error = runCatching { cache.putReadOnly("item-2.png", ByteArray(6) { 2 }) }.exceptionOrNull()
        assertTrue("Expected IOException when eviction fails", error is IOException)
        assertTrue(cache.contains("item-1.png"))
        assertFalse(cache.contains("item-2.png"))
        assertEquals(6L, cache.stats().totalBytes)
        assertEquals(0, cache.orphanTempFileCount())
    }

    @Test
    fun failedAtomicRenamePreservesExistingReadOnlyTargetAndRemovesStagedTempFile() {
        val seedCache = PhotosSandboxCache(tempDir)
        val originalBytes = byteArrayOf(1, 2, 3, 4)
        val existing = seedCache.putReadOnly("item-1.png", originalBytes)
        assertFalse(existing.canWrite())

        val failingMoveCache = PhotosSandboxCache(
            cacheRootDir = tempDir,
            atomicMove = { _, _ -> throw IOException("Simulated atomic move failure") },
        )

        val error = runCatching {
            failingMoveCache.putReadOnly("item-1.png", byteArrayOf(9, 8, 7, 6))
        }.exceptionOrNull()
        assertTrue("Expected IOException on failed atomic replace", error is IOException)
        assertArrayEquals(
            "Existing target must remain intact on failed atomic replace",
            originalBytes,
            failingMoveCache.openReadOnlyBytes("item-1.png"),
        )
        assertFalse(existing.canWrite())
        assertEquals("Staged .tmp_ file must be cleaned up", 0, failingMoveCache.orphanTempFileCount())
    }

    @Test
    fun clearAllRemovesCommittedAndOrphanTempFilesAndReportsFailureWhenDeleteFails() {
        var allowDelete = true
        val cache = PhotosSandboxCache(
            cacheRootDir = tempDir,
            deleteFile = { file ->
                if (!allowDelete) {
                    false
                } else {
                    file.setWritable(true, true)
                    file.delete()
                }
            },
        )

        cache.putReadOnly("item-a.png", ByteArray(4) { 3 })
        val orphanTmp = File(tempDir, "${PhotosSandboxCache.TEMP_PREFIX}interrupted_123")
        orphanTmp.writeBytes(byteArrayOf(7, 7, 7))
        orphanTmp.setWritable(false, false)

        assertEquals(1, cache.stats().fileCount)
        assertEquals(1, cache.orphanTempFileCount())

        allowDelete = false
        assertFalse("clearAll must return false when deletion fails", cache.clearAll())
        assertEquals(1, cache.stats().fileCount)
        assertEquals(1, cache.orphanTempFileCount())

        allowDelete = true
        assertTrue("clearAll must delete committed entries and orphan .tmp_ files", cache.clearAll())
        assertEquals(0, cache.stats().fileCount)
        assertEquals(0L, cache.stats().totalBytes)
        assertEquals(0, cache.orphanTempFileCount())
    }

    @Test
    fun openReadOnlyBytesEnforcesMaxEntryBytesBound() {
        val cache = PhotosSandboxCache(
            cacheRootDir = tempDir,
            maxTotalBytes = 64L,
            maxEntryBytes = 8L,
        )
        val oversized = File(tempDir, "oversized.png")
        oversized.writeBytes(ByteArray(16) { 5 })
        oversized.setWritable(false, false)

        assertNull(
            "openReadOnlyBytes must refuse files exceeding maxEntryBytes",
            cache.openReadOnlyBytes("oversized.png"),
        )
    }

    @Test
    fun validateCachedImageAcceptsValidPngAndRejectsCorruptOrHtmlPayloads() {
        val cache = PhotosSandboxCache(tempDir)
        val validPng = byteArrayOf(
            0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        )
        cache.putReadOnly("valid.png", validPng)
        assertTrue(cache.validateCachedImage("valid.png"))

        val htmlError = "<html>410 Gone</html>".toByteArray(Charsets.UTF_8)
        cache.putReadOnly("corrupt.png", htmlError)
        assertFalse("HTML error payload must fail image cache validation", cache.validateCachedImage("corrupt.png"))

        cache.putReadOnly("tiny.png", byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47))
        assertFalse("Truncated payload must fail image cache validation", cache.validateCachedImage("tiny.png"))
    }
}
