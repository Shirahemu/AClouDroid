package app.acloudroid.suite.securestorage

/**
 * Authenticated versioned envelope for AES-256-GCM encrypted session records.
 *
 * Binary layout (big-endian):
 * - `[0..4)`   magic `"ACSS"` (`0x41 0x43 0x53 0x53`)
 * - `[4]`      envelope version (`0x01`)
 * - `[5]`      cipher suite (`0x01` = AES-256-GCM, 96-bit IV, 128-bit tag)
 * - `[6]`      IV length in bytes (`12`)
 * - `[7]`      GCM tag length in bytes (`16`)
 * - `[8..20)`  fresh 12-byte GCM IV/nonce
 * - `[20..N)`  ciphertext || 16-byte GCM authentication tag
 *
 * The entire 20-byte header plus the store's UTF-8 scope context is authenticated as GCM AAD,
 * preventing version downgrade, header tampering, or cross-slot ciphertext transplant.
 */
internal object SessionEnvelope {
    private val MAGIC = byteArrayOf(0x41, 0x43, 0x53, 0x53) // "ACSS"
    const val VERSION_V1: Byte = 0x01
    const val CIPHER_SUITE_AES_256_GCM: Byte = 0x01
    const val GCM_IV_BYTES: Int = 12
    const val GCM_TAG_BYTES: Int = 16
    const val GCM_TAG_BITS: Int = GCM_TAG_BYTES * 8
    const val HEADER_BYTES: Int = 4 + 1 + 1 + 1 + 1 + GCM_IV_BYTES // 20
    const val MIN_ENVELOPE_BYTES: Int = HEADER_BYTES + GCM_TAG_BYTES // 36
    const val MAX_ENVELOPE_BYTES: Int = 64 * 1024 // 64 KiB upper bound

    class Parsed(
        val header: ByteArray,
        val iv: ByteArray,
        val ciphertextWithTag: ByteArray,
    )

    fun buildHeader(iv: ByteArray): ByteArray {
        require(iv.size == GCM_IV_BYTES) { "GCM IV must be exactly $GCM_IV_BYTES bytes" }
        val header = ByteArray(HEADER_BYTES)
        System.arraycopy(MAGIC, 0, header, 0, MAGIC.size)
        header[4] = VERSION_V1
        header[5] = CIPHER_SUITE_AES_256_GCM
        header[6] = GCM_IV_BYTES.toByte()
        header[7] = GCM_TAG_BYTES.toByte()
        System.arraycopy(iv, 0, header, 8, GCM_IV_BYTES)
        return header
    }

    fun buildAad(header: ByteArray, scopeContext: ByteArray): ByteArray {
        val aad = ByteArray(header.size + scopeContext.size)
        System.arraycopy(header, 0, aad, 0, header.size)
        System.arraycopy(scopeContext, 0, aad, header.size, scopeContext.size)
        return aad
    }

    fun pack(header: ByteArray, ciphertextWithTag: ByteArray): ByteArray {
        require(header.size == HEADER_BYTES) { "Invalid envelope header length" }
        require(ciphertextWithTag.size >= GCM_TAG_BYTES) { "Ciphertext shorter than GCM tag" }
        val total = header.size + ciphertextWithTag.size
        require(total <= MAX_ENVELOPE_BYTES) { "Envelope exceeds maximum permitted size" }
        val out = ByteArray(total)
        System.arraycopy(header, 0, out, 0, header.size)
        System.arraycopy(ciphertextWithTag, 0, out, header.size, ciphertextWithTag.size)
        return out
    }

    fun parse(raw: ByteArray): Parsed? {
        if (raw.size < MIN_ENVELOPE_BYTES || raw.size > MAX_ENVELOPE_BYTES) return null
        for (i in MAGIC.indices) {
            if (raw[i] != MAGIC[i]) return null
        }
        if (raw[4] != VERSION_V1) return null
        if (raw[5] != CIPHER_SUITE_AES_256_GCM) return null
        if ((raw[6].toInt() and 0xFF) != GCM_IV_BYTES) return null
        if ((raw[7].toInt() and 0xFF) != GCM_TAG_BYTES) return null

        val header = raw.copyOfRange(0, HEADER_BYTES)
        val iv = raw.copyOfRange(8, 8 + GCM_IV_BYTES)
        val ciphertextWithTag = raw.copyOfRange(HEADER_BYTES, raw.size)
        if (ciphertextWithTag.size < GCM_TAG_BYTES) return null

        return Parsed(
            header = header,
            iv = iv,
            ciphertextWithTag = ciphertextWithTag,
        )
    }
}
