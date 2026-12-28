package app.acloudroid.suite.securestorage

/**
 * Binary encoder/decoder for [StoredSessionRecord] plaintext payloads.
 *
 * Operates directly on [ByteArray] buffers to avoid creating immutable [String] copies of
 * secret fields (`dsid` and `cookieHeader`).
 *
 * Wire layout (big-endian):
 * - `[0]`      payload version (`0x01`)
 * - `[1]`      region wire code (`0x01` Global, `0x02` MainlandChina)
 * - `[2..10)`  generation (8-byte big-endian non-negative int64)
 * - `[10..12)` dsid length (uint16, 1..64)
 * - `[12..14)` clientId length (uint16, 1..64)
 * - `[14..18)` cookieHeader length (uint32, 1..16384)
 * - `[18..)`   dsidUtf8 || clientIdUtf8 || cookieHeaderUtf8
 */
internal object SessionPayloadCodec {
    private const val PAYLOAD_VERSION_V1: Byte = 0x01
    private const val FIXED_HEADER_BYTES: Int = 18

    fun encode(record: StoredSessionRecord): ByteArray? {
        if (record.isClosed()) return null
        if (record.generation < 0L) return null
        if (!StoredSessionRecord.isValidIdentifierString(
                record.clientId,
                StoredSessionRecord.MAX_CLIENT_ID_LENGTH,
            )
        ) {
            return null
        }

        val clientIdBytes = record.clientId.toByteArray(Charsets.UTF_8)
        if (clientIdBytes.isEmpty() || clientIdBytes.size > StoredSessionRecord.MAX_CLIENT_ID_LENGTH) {
            return null
        }

        return try {
            record.dsid.useBytes { dsidBytes ->
                if (!StoredSessionRecord.isValidIdentifierBytes(
                        dsidBytes,
                        StoredSessionRecord.MAX_DSID_BYTES,
                    )
                ) {
                    return@useBytes null
                }
                record.cookieHeader.useBytes { cookieBytes ->
                    if (!StoredSessionRecord.isValidCookieHeaderBytes(cookieBytes)) {
                        return@useBytes null
                    }
                    val totalSize = FIXED_HEADER_BYTES +
                        dsidBytes.size +
                        clientIdBytes.size +
                        cookieBytes.size
                    val out = ByteArray(totalSize)
                    var pos = 0
                    out[pos++] = PAYLOAD_VERSION_V1
                    out[pos++] = record.region.wireCode
                    writeLongBe(out, pos, record.generation)
                    pos += 8
                    writeUShortBe(out, pos, dsidBytes.size)
                    pos += 2
                    writeUShortBe(out, pos, clientIdBytes.size)
                    pos += 2
                    writeIntBe(out, pos, cookieBytes.size)
                    pos += 4

                    System.arraycopy(dsidBytes, 0, out, pos, dsidBytes.size)
                    pos += dsidBytes.size
                    System.arraycopy(clientIdBytes, 0, out, pos, clientIdBytes.size)
                    pos += clientIdBytes.size
                    System.arraycopy(cookieBytes, 0, out, pos, cookieBytes.size)
                    out
                }
            }
        } catch (_: IllegalStateException) {
            null
        }
    }

    fun decode(plaintext: ByteArray): StoredSessionRecord? {
        if (plaintext.size < FIXED_HEADER_BYTES) return null
        if (plaintext[0] != PAYLOAD_VERSION_V1) return null

        val region = SessionRegion.fromWireCode(plaintext[1]) ?: return null
        val generation = readLongBe(plaintext, 2)
        if (generation < 0L) return null

        val dsidLen = readUShortBe(plaintext, 10)
        val clientIdLen = readUShortBe(plaintext, 12)
        val cookieLen = readIntBe(plaintext, 14)

        if (dsidLen <= 0 || dsidLen > StoredSessionRecord.MAX_DSID_BYTES) return null
        if (clientIdLen <= 0 || clientIdLen > StoredSessionRecord.MAX_CLIENT_ID_LENGTH) return null
        if (cookieLen <= 0 || cookieLen > StoredSessionRecord.MAX_COOKIE_HEADER_BYTES) return null

        val expectedSize = FIXED_HEADER_BYTES.toLong() +
            dsidLen.toLong() +
            clientIdLen.toLong() +
            cookieLen.toLong()
        if (plaintext.size.toLong() != expectedSize) return null

        var pos = FIXED_HEADER_BYTES
        val dsidBytes = plaintext.copyOfRange(pos, pos + dsidLen)
        pos += dsidLen
        val clientIdBytes = plaintext.copyOfRange(pos, pos + clientIdLen)
        pos += clientIdLen
        val cookieBytes = plaintext.copyOfRange(pos, pos + cookieLen)

        val clientId = String(clientIdBytes, Charsets.UTF_8)
        return StoredSessionRecord.createFromOwnedValidated(
            region = region,
            dsidOwned = dsidBytes,
            generation = generation,
            cookieHeaderOwned = cookieBytes,
            clientId = clientId,
        )
    }

    private fun writeUShortBe(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    private fun readUShortBe(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun writeIntBe(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }

    private fun readIntBe(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 24) or
            ((buf[offset + 1].toInt() and 0xFF) shl 16) or
            ((buf[offset + 2].toInt() and 0xFF) shl 8) or
            (buf[offset + 3].toInt() and 0xFF)

    private fun writeLongBe(buf: ByteArray, offset: Int, value: Long) {
        for (i in 0 until 8) {
            buf[offset + i] = ((value ushr ((7 - i) * 8)) and 0xFFL).toByte()
        }
    }

    private fun readLongBe(buf: ByteArray, offset: Int): Long {
        var result = 0L
        for (i in 0 until 8) {
            result = (result shl 8) or (buf[offset + i].toLong() and 0xFFL)
        }
        return result
    }
}
