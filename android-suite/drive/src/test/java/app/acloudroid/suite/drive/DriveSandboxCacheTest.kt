package app.acloudroid.suite.drive

import app.acloudroid.suite.drive.storage.DriveSandboxCache
import java.io.File
import java.io.IOException
import java.io.SyncFailedException
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class DriveSandboxCacheTest {

    private lateinit var tempRoot: File

    @Before
    fun setUp() {
        tempRoot = Files.createTempDirectory("drive-sandbox-cache-test").toFile()
    }

    @After
    fun tearDown() {
        tempRoot.walkBottomUp().forEach {
            it.setWritable(true, true)
            it.delete()
        }
    }

    @Test
    fun defaultConstructionDisablesWritesForReleaseAndLiveIsolation() {
        val readOnlyCache = DriveSandboxCache(tempRoot)
        val result = runCatching {
            readOnlyCache.putReadOnly("syn_key_blocked", "blocked".toByteArray())
        }
        assertTrue(result.exceptionOrNull() is IllegalStateException)
        assertFalse(readOnlyCache.contains("syn_key_blocked"))
        assertEquals(0, readOnlyCache.stats().fileCount)
    }

    @Test
    fun putReadOnlyStatsAndClearWorkWhenSyntheticWritesEnabled() {
        val cache = DriveSandboxCache(tempRoot, allowSyntheticWrites = true)
        val payload = "synthetic-preview-bytes".toByteArray(Charsets.UTF_8)

        cache.putReadOnly("syn_key_001", payload)

        assertTrue(cache.contains("syn_key_001"))
        assertArrayEquals(payload, cache.openReadOnlyBytes("syn_key_001"))
        assertEquals(1, cache.stats().fileCount)
        assertEquals(payload.size.toLong(), cache.stats().totalBytes)

        assertTrue(cache.clearAll())
        assertFalse(cache.contains("syn_key_001"))
        assertEquals(0, cache.stats().fileCount)
        assertEquals(0L, cache.stats().totalBytes)
    }

    @Test
    fun rejectsTraversalHiddenBlankAndControlCharKeys() {
        val cache = DriveSandboxCache(tempRoot, allowSyntheticWrites = true)
        val badKeys = listOf(
            "",
            "   ",
            "../escape",
            "a/b",
            "a\\b",
            ".hidden",
            "foo..bar",
            "bad\nkey",
            "a".repeat(121),
        )
        badKeys.forEach { key ->
            assertFalse("Expected invalid key: $key", DriveSandboxCache.isValidCacheKey(key))
            val failed = runCatching { cache.putReadOnly(key, byteArrayOf(1, 2, 3)) }.isFailure
            assertTrue("putReadOnly must reject key: $key", failed)
        }
    }

    @Test
    fun fsyncFailureFailsClosedDeletesTempFileAndPreservesPreviousEntry() {
        var failSync = false
        val cache = DriveSandboxCache(
            cacheRootDir = tempRoot,
            allowSyntheticWrites = true,
            syncFd = { fd ->
                if (failSync) throw SyncFailedException("Injected fsync failure")
                fd.sync()
            },
        )

        val original = "committed-v1".toByteArray()
        cache.putReadOnly("doc_key", original)

        failSync = true
        val failed = runCatching { cache.putReadOnly("doc_key", "unflushed-v2".toByteArray()) }
        assertTrue(failed.exceptionOrNull() is SyncFailedException)
        assertEquals(0, cache.orphanTempFileCount())
        assertArrayEquals(original, cache.openReadOnlyBytes("doc_key"))
    }

    @Test
    fun atomicMoveFailureCleansTempFileAndPreservesPreviousEntry() {
        var failMove = false
        val cache = DriveSandboxCache(
            cacheRootDir = tempRoot,
            allowSyntheticWrites = true,
            atomicMove = { src, dst ->
                if (failMove) throw IOException("Injected atomic rename failure")
                Files.move(src, dst, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            },
        )

        val original = "v1".toByteArray()
        cache.putReadOnly("doc_key", original)

        failMove = true
        val updateFailed = runCatching { cache.putReadOnly("doc_key", "v2".toByteArray()) }
        assertTrue(updateFailed.exceptionOrNull() is IOException)
        assertEquals(0, cache.orphanTempFileCount())
        assertArrayEquals(original, cache.openReadOnlyBytes("doc_key"))
    }

    @Test
    fun enforcesPeakPhysicalBudgetDuringReplacementAndEvictionFailure() {
        var allowEvict = true
        val cache = DriveSandboxCache(
            cacheRootDir = tempRoot,
            allowSyntheticWrites = true,
            maxTotalBytes = 10L,
            maxEntryBytes = 6L,
            deleteFile = { file ->
                if (!allowEvict) {
                    false
                } else {
                    file.setWritable(true, true)
                    file.delete()
                }
            },
        )

        val oversizeFailed = runCatching { cache.putReadOnly("too_big", ByteArray(7)) }.isFailure
        assertTrue(oversizeFailed)

        cache.putReadOnly("entry_a", ByteArray(5) { 1 })
        File(tempRoot, "entry_a").setLastModified(1_000L)
        cache.putReadOnly("entry_b", ByteArray(5) { 2 })
        File(tempRoot, "entry_b").setLastModified(2_000L)

        // If eviction fails, putReadOnly fails closed before staging any temp file.
        allowEvict = false
        val failedEvict = runCatching { cache.putReadOnly("entry_c", ByteArray(4) { 3 }) }
        assertTrue(failedEvict.exceptionOrNull() is IOException)
        assertEquals(0, cache.orphanTempFileCount())
        assertTrue(cache.contains("entry_a"))

        // With eviction enabled, oldest (entry_a) is evicted so peak <= 10 bytes.
        allowEvict = true
        cache.putReadOnly("entry_c", ByteArray(4) { 3 })
        assertFalse(cache.contains("entry_a"))
        assertTrue(cache.contains("entry_b"))
        assertTrue(cache.contains("entry_c"))
        assertTrue(cache.stats().totalBytes <= 10L)

        // Replacing entry_b (5 bytes) with 6 bytes while entry_c (4 bytes) exists requires
        // peak 5 + 4 + 6 = 15 > 10, so eviction runs first to stay within peak budget.
        File(tempRoot, "entry_b").setLastModified(3_000L)
        File(tempRoot, "entry_c").setLastModified(4_000L)
        cache.putReadOnly("entry_b", ByteArray(6) { 9 })
        assertTrue(cache.contains("entry_b"))
        assertTrue(cache.stats().totalBytes <= 10L)
    }

    @Test
    fun rejectsSymlinkTargetAndSymlinkRootFailClosed() {
        val outside = Files.createTempFile("drive-outside-target", ".txt").toFile()
        try {
            outside.writeText("outside-content")
            val cache = DriveSandboxCache(tempRoot, allowSyntheticWrites = true)
            val linkTarget = File(tempRoot, "syn_link_key").toPath()
            Files.createSymbolicLink(linkTarget, outside.toPath())

            val writeFailed = runCatching {
                cache.putReadOnly("syn_link_key", "overwrite".toByteArray())
            }
            assertTrue(writeFailed.exceptionOrNull() is IOException)
            assertNull(cache.openReadOnlyBytes("syn_link_key"))
            assertEquals("outside-content", outside.readText())

            val symlinkRootDir = Files.createTempDirectory("drive-symlink-parent").toFile()
            val linkRoot = File(symlinkRootDir, "link-root")
            Files.createSymbolicLink(linkRoot.toPath(), tempRoot.toPath())
            try {
                val symlinkRootCache = DriveSandboxCache(linkRoot, allowSyntheticWrites = true)
                val rootWriteFailed = runCatching {
                    symlinkRootCache.putReadOnly("any_key", "data".toByteArray())
                }
                assertTrue(rootWriteFailed.exceptionOrNull() is IOException)
                assertFalse(symlinkRootCache.clearAll())
            } finally {
                Files.deleteIfExists(linkRoot.toPath())
                symlinkRootDir.delete()
            }
        } finally {
            outside.delete()
        }
    }

    @Test
    fun openReadOnlyBytesEnforcesRequestedMaxCapAndClearAllReportsDeletionFailure() {
        var allowDelete = true
        val cache = DriveSandboxCache(
            cacheRootDir = tempRoot,
            allowSyntheticWrites = true,
            deleteFile = { file ->
                if (!allowDelete) {
                    false
                } else {
                    file.setWritable(true, true)
                    file.delete()
                }
            },
        )

        cache.putReadOnly("capped_key", ByteArray(32) { 7 })
        assertNull(cache.openReadOnlyBytes("capped_key", maxBytes = 16L))
        assertEquals(32, cache.openReadOnlyBytes("capped_key", maxBytes = 32L)?.size)

        allowDelete = false
        assertFalse(cache.clearAll())
        assertEquals(1, cache.stats().fileCount)

        allowDelete = true
        assertTrue(cache.clearAll())
        assertEquals(0, cache.stats().fileCount)
    }
}
