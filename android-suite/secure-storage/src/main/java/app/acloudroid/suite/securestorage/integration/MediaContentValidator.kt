package app.acloudroid.suite.securestorage.integration

/**
 * Container magic-byte and content-type validator aligned with Rust `icloud_photos::media`.
 *
 * Pure, bounded byte inspection with zero logging and zero external dependencies.
 */
object MediaContentValidator {
    const val MAGIC_PROBE_BYTES: Int = 64

    /**
     * Detects recognized photo/video container magic bytes from the leading bytes of a stream.
     */
    fun detectMagic(prefix: ByteArray, length: Int = prefix.size): MediaMagicKind? {
        val len = minOf(length, prefix.size)
        if (len >= 3 &&
            (prefix[0].toInt() and 0xFF) == 0xFF &&
            (prefix[1].toInt() and 0xFF) == 0xD8 &&
            (prefix[2].toInt() and 0xFF) == 0xFF
        ) {
            return MediaMagicKind.JPEG
        }
        if (len >= 8 &&
            (prefix[0].toInt() and 0xFF) == 0x89 &&
            prefix[1] == 0x50.toByte() &&
            prefix[2] == 0x4E.toByte() &&
            prefix[3] == 0x47.toByte() &&
            prefix[4] == 0x0D.toByte() &&
            prefix[5] == 0x0A.toByte() &&
            prefix[6] == 0x1A.toByte() &&
            prefix[7] == 0x0A.toByte()
        ) {
            return MediaMagicKind.PNG
        }
        if (len >= 6 &&
            prefix[0] == 'G'.code.toByte() &&
            prefix[1] == 'I'.code.toByte() &&
            prefix[2] == 'F'.code.toByte() &&
            prefix[3] == '8'.code.toByte() &&
            (prefix[4] == '7'.code.toByte() || prefix[4] == '9'.code.toByte()) &&
            prefix[5] == 'a'.code.toByte()
        ) {
            return MediaMagicKind.GIF
        }
        if (len >= 12 &&
            prefix[0] == 'R'.code.toByte() &&
            prefix[1] == 'I'.code.toByte() &&
            prefix[2] == 'F'.code.toByte() &&
            prefix[3] == 'F'.code.toByte() &&
            prefix[8] == 'W'.code.toByte() &&
            prefix[9] == 'E'.code.toByte() &&
            prefix[10] == 'B'.code.toByte() &&
            prefix[11] == 'P'.code.toByte()
        ) {
            return MediaMagicKind.WEBP
        }
        if (len >= 12 &&
            prefix[4] == 'f'.code.toByte() &&
            prefix[5] == 't'.code.toByte() &&
            prefix[6] == 'y'.code.toByte() &&
            prefix[7] == 'p'.code.toByte() &&
            isPrintableAsciiBrand(prefix, 8, 12)
        ) {
            return MediaMagicKind.ISO_BMFF
        }
        return null
    }

    /**
     * Returns `true` if the leading bytes look like an HTML or XML error payload returned
     * unexpectedly with HTTP 200.
     */
    fun isHtmlOrXmlErrorPayload(prefix: ByteArray, length: Int = prefix.size): Boolean {
        val len = minOf(length, prefix.size)
        var start = 0
        while (start < len && isAsciiWhitespace(prefix[start].toInt() and 0xFF)) {
            start += 1
        }
        val remaining = len - start
        if (remaining < 5) return false
        val checkLen = minOf(remaining, 16)
        val lowered = ByteArray(checkLen)
        for (i in 0 until checkLen) {
            val b = prefix[start + i].toInt() and 0xFF
            lowered[i] = if (b in 'A'.code..'Z'.code) (b + 32).toByte() else b.toByte()
        }
        return startsWithAscii(lowered, "<!doctype") ||
            startsWithAscii(lowered, "<html") ||
            startsWithAscii(lowered, "<?xml") ||
            startsWithAscii(lowered, "<error") ||
            startsWithAscii(lowered, "<head") ||
            startsWithAscii(lowered, "<body")
    }

    fun isMagicAllowedForExpectedKind(
        magic: MediaMagicKind,
        expectedKind: MediaExpectedKind,
    ): Boolean = when (expectedKind) {
        MediaExpectedKind.ANY_SUPPORTED_MEDIA -> true
        MediaExpectedKind.PREVIEW_IMAGE -> when (magic) {
            MediaMagicKind.JPEG,
            MediaMagicKind.PNG,
            MediaMagicKind.GIF,
            MediaMagicKind.WEBP,
            -> true
            MediaMagicKind.ISO_BMFF -> false
        }
    }

    fun isContentTypeConsistentWithMagic(
        declaredContentType: MediaContentType?,
        magic: MediaMagicKind,
    ): Boolean {
        if (declaredContentType == null) return true
        return when (declaredContentType) {
            MediaContentType.IMAGE_JPEG -> magic == MediaMagicKind.JPEG
            MediaContentType.IMAGE_PNG -> magic == MediaMagicKind.PNG
            MediaContentType.IMAGE_GIF -> magic == MediaMagicKind.GIF
            MediaContentType.IMAGE_WEBP -> magic == MediaMagicKind.WEBP
            MediaContentType.IMAGE_HEIC,
            MediaContentType.VIDEO_MP4,
            MediaContentType.VIDEO_QUICKTIME,
            -> magic == MediaMagicKind.ISO_BMFF
        }
    }

    fun validatePayloadHeader(
        prefix: ByteArray,
        length: Int,
        expectedKind: MediaExpectedKind,
        declaredContentType: MediaContentType?,
    ): MediaMagicKind? {
        if (isHtmlOrXmlErrorPayload(prefix, length)) return null
        val magic = detectMagic(prefix, length) ?: return null
        if (!isMagicAllowedForExpectedKind(magic, expectedKind)) return null
        if (!isContentTypeConsistentWithMagic(declaredContentType, magic)) return null
        return magic
    }

    private fun isPrintableAsciiBrand(bytes: ByteArray, from: Int, toExclusive: Int): Boolean {
        for (i in from until toExclusive) {
            val v = bytes[i].toInt() and 0xFF
            if (v < 0x20 || v > 0x7E) return false
        }
        return true
    }

    private fun isAsciiWhitespace(v: Int): Boolean =
        v == 0x20 || v == 0x09 || v == 0x0A || v == 0x0D

    private fun startsWithAscii(bytes: ByteArray, asciiPrefix: String): Boolean {
        if (bytes.size < asciiPrefix.length) return false
        for (i in asciiPrefix.indices) {
            if (bytes[i] != asciiPrefix[i].code.toByte()) return false
        }
        return true
    }
}
