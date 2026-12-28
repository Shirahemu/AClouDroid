package app.acloudroid.suite.photos

import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import java.io.File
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
    fun clearAllDeletesOnlyCacheEntriesAndResetsStats() {
        val cache = PhotosSandboxCache(tempDir)
        cache.putReadOnly("item-a.png", ByteArray(4) { 3 })
        cache.putReadOnly("item-b.png", ByteArray(8) { 4 })
        assertEquals(2, cache.stats().fileCount)

        assertTrue(cache.clearAll())
        assertEquals(0, cache.stats().fileCount)
        assertEquals(0L, cache.stats().totalBytes)
    }

    @Test
    fun sanitizeExportFilenameStripsUnsafeCharactersAndPreservesSafeExtension() {
        assertEquals(
            "SYN_PHOTO_001.png",
            PhotosSandboxCache.sanitizeExportFilename("SYN_PHOTO_001.png"),
        )
        assertEquals(
            "__etc_passwd.png",
            PhotosSandboxCache.sanitizeExportFilename("../etc/passwd"),
        )
        assertEquals(
            "photo_export.png",
            PhotosSandboxCache.sanitizeExportFilename("..."),
        )
        assertEquals(
            "photo_export.png",
            PhotosSandboxCache.sanitizeExportFilename("///\\\\.."),
        )
        assertEquals(
            "trailing_dot.png",
            PhotosSandboxCache.sanitizeExportFilename("trailing_dot."),
        )
        assertEquals(
            "my_photo_2026.jpg",
            PhotosSandboxCache.sanitizeExportFilename("my..photo..2026.jpg"),
        )
    }
}
