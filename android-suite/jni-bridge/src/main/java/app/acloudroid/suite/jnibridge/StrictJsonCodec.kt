package app.acloudroid.suite.jnibridge

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/**
 * Zero-dependency, strict UTF-8, bounded RFC 8259 JSON codec for JNI DTO framing.
 *
 * Security invariants:
 * - Rejects inputs/outputs exceeding [BridgeConstants.MAX_DTO_JSON_BYTES] (1 MiB) before parsing.
 * - Uses [CodingErrorAction.REPORT] for strict UTF-8 decoding (no silent U+FFFD replacement).
 * - Enforces a maximum nesting depth of 32 to prevent stack overflow on malformed payloads.
 * - Works identically on Android runtime and pure JVM unit tests without `org.json` mocking.
 */
internal object StrictJsonCodec {
    private const val MAX_DEPTH: Int = 32

    fun encodeObject(fields: Map<String, Any?>): ByteArray? {
        val sb = StringBuilder(256)
        writeValue(sb, fields)
        val bytes = sb.toString().toByteArray(StandardCharsets.UTF_8)
        return if (bytes.size <= BridgeConstants.MAX_DTO_JSON_BYTES) bytes else null
    }

    fun decodeStrictUtf8Object(bytes: ByteArray): Result<Map<String, Any?>> {
        if (bytes.size > BridgeConstants.MAX_DTO_JSON_BYTES) {
            return Result.failure(CodecException(BridgeErrorCode.PAYLOAD_TOO_LARGE))
        }
        val text = try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: Throwable) {
            return Result.failure(CodecException(BridgeErrorCode.INVALID_UTF8))
        }
        val parser = Parser(text)
        val parsed = try {
            parser.parseRootObject()
        } catch (e: CodecException) {
            return Result.failure(e)
        } catch (_: Throwable) {
            return Result.failure(CodecException(BridgeErrorCode.PARSE))
        }
        return Result.success(parsed)
    }

    fun <T> decodeEnvelope(
        bytes: ByteArray,
        parseData: (Map<String, Any?>) -> T?,
    ): BridgeResult<T> {
        val root = decodeStrictUtf8Object(bytes).getOrElse { err ->
            val code = (err as? CodecException)?.code ?: BridgeErrorCode.PARSE
            return BridgeResult.Failure(
                BridgeError.local(code, "Failed to decode bridge response envelope."),
            )
        }

        val schemaVersion = root.intField("schemaVersion")
        if (schemaVersion != BridgeConstants.DTO_SCHEMA_VERSION) {
            return BridgeResult.Failure(
                BridgeError.local(
                    BridgeErrorCode.SCHEMA_VERSION_MISMATCH,
                    "Unsupported bridge response schema version.",
                ),
            )
        }

        val ok = root.boolField("ok") ?: return BridgeResult.Failure(
            BridgeError.local(BridgeErrorCode.PARSE, "Missing ok flag in bridge response."),
        )
        val committed = root.boolField("committed") ?: false
        val cancelledAfterCommit = root.boolField("cancelledAfterCommit") ?: false

        if (!ok) {
            val errObj = root.objField("error")
                ?: return BridgeResult.Failure(
                    BridgeError.local(BridgeErrorCode.PARSE, "Missing error payload in bridge response."),
                )
            return BridgeResult.Failure(parseError(errObj))
        }

        val dataObj = root.objField("data")
            ?: return BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.PARSE, "Missing data payload in bridge response."),
            )
        val decoded = parseData(dataObj)
            ?: return BridgeResult.Failure(
                BridgeError.local(BridgeErrorCode.PARSE, "Failed to decode typed bridge payload."),
            )

        return if (committed && cancelledAfterCommit) {
            BridgeResult.CommittedAfterCancel(decoded)
        } else {
            BridgeResult.Success(decoded)
        }
    }

    fun parseError(obj: Map<String, Any?>): BridgeError {
        val code = obj.strField("code")?.let(BridgeErrorCode::fromWireName) ?: BridgeErrorCode.UNKNOWN
        val protocolCode = obj.strField("protocolCode") ?: "UNKNOWN"
        val message = obj.strField("message") ?: "The operation could not be completed."
        val recoveryReason = obj.strField("recoveryReason")?.let(RecoveryReason::fromWireName)
        val shouldRefreshMediaHandles = obj.boolField("shouldRefreshMediaHandles") ?: false
        val shouldResetCursor = obj.boolField("shouldResetCursor") ?: false
        val isRetryable = obj.boolField("isRetryable") ?: false
        val httpStatus = obj.intField("httpStatus")
        val retryAfterSecs = obj.longField("retryAfterSecs")
        return BridgeError(
            code = code,
            protocolCode = protocolCode,
            message = message,
            recoveryReason = recoveryReason,
            shouldRefreshMediaHandles = shouldRefreshMediaHandles,
            shouldResetCursor = shouldResetCursor,
            isRetryable = isRetryable,
            httpStatus = httpStatus,
            retryAfterSecs = retryAfterSecs,
        )
    }

    fun parseHandshake(obj: Map<String, Any?>): AbiHandshakeResult? {
        val abiMajor = obj.intField("abiMajor") ?: return null
        val abiMinor = obj.intField("abiMinor") ?: return null
        val dtoSchemaVersion = obj.intField("dtoSchemaVersion") ?: return null
        val maxDtoBytes = obj.intField("maxDtoBytes") ?: return null
        val maxSecretBytes = obj.intField("maxSecretBytes") ?: return null
        val maxConcurrentOps = obj.intField("maxConcurrentOps") ?: return null
        val compatible = obj.boolField("compatible") ?: return null
        return AbiHandshakeResult(
            abiMajor = abiMajor,
            abiMinor = abiMinor,
            dtoSchemaVersion = dtoSchemaVersion,
            maxDtoBytes = maxDtoBytes,
            maxSecretBytes = maxSecretBytes,
            maxConcurrentOps = maxConcurrentOps,
            compatible = compatible,
        )
    }

    fun parseSessionSummary(obj: Map<String, Any?>): SessionSummary? {
        val state = obj.strField("state")?.let(SessionStateKind::fromWireName) ?: return null
        val region = obj.strField("region")?.let(BridgeRegion::fromWireName) ?: return null
        val generation = obj.longField("generation") ?: return null
        return SessionSummary(
            state = state,
            region = region,
            generation = generation,
            hasAuthToken = obj.boolField("hasAuthToken") ?: return null,
            hasHsaTrust = obj.boolField("hasHsaTrust") ?: return null,
            hasCloudKitPcs = obj.boolField("hasCloudKitPcs") ?: return null,
            hasCkDatabaseEndpoint = obj.boolField("hasCkDatabaseEndpoint") ?: return null,
            hasDriveEndpoint = obj.boolField("hasDriveEndpoint") ?: return null,
            hasDocsEndpoint = obj.boolField("hasDocsEndpoint") ?: return null,
            hasCalendarEndpoint = obj.boolField("hasCalendarEndpoint") ?: return null,
            hasContactsEndpoint = obj.boolField("hasContactsEndpoint") ?: return null,
            hasPhotosUploadEndpoint = obj.boolField("hasPhotosUploadEndpoint") ?: return null,
        )
    }

    fun parseSessionStatus(obj: Map<String, Any?>): SessionStatus? {
        val ownerId = obj.longField("ownerId") ?: return null
        val summary = obj.objField("summary")?.let(::parseSessionSummary) ?: return null
        val authInProgress = obj.boolField("authInProgress") ?: return null
        return SessionStatus(ownerId = ownerId, summary = summary, authInProgress = authInProgress)
    }

    fun parseAuthAttemptHandle(obj: Map<String, Any?>): AuthAttemptHandle? {
        val ownerId = obj.longField("ownerId") ?: return null
        val attemptId = obj.longField("attemptId") ?: return null
        val sessionGeneration = obj.longField("sessionGeneration") ?: return null
        return AuthAttemptHandle(ownerId, attemptId, sessionGeneration)
    }

    fun parseChallenge(obj: Map<String, Any?>): SecondFactorChallenge? {
        val smsOnly = obj.boolField("smsOnly") ?: return null
        val phonesList = obj.listField("trustedPhones") ?: return null
        val phones = phonesList.mapNotNull { item ->
            val m = item as? Map<*, *> ?: return@mapNotNull null
            @Suppress("UNCHECKED_CAST")
            val typed = m as Map<String, Any?>
            val id = typed.intField("id") ?: return@mapNotNull null
            val masked = typed.strField("maskedNumber") ?: return@mapNotNull null
            val pushMode = typed.strField("pushMode")
            TrustedPhone(id = id, maskedNumber = masked, pushMode = pushMode)
        }
        if (phones.size != phonesList.size) return null
        return SecondFactorChallenge(smsOnly = smsOnly, trustedPhones = phones)
    }

    fun parseSignInOutcome(obj: Map<String, Any?>): SignInOutcome? = when (obj.strField("kind")) {
        "SECOND_FACTOR_REQUIRED" -> {
            val attempt = obj.objField("attempt")?.let(::parseAuthAttemptHandle) ?: return null
            val challenge = obj.objField("challenge")?.let(::parseChallenge) ?: return null
            SignInOutcome.SecondFactorRequired(attempt, challenge)
        }
        "AUTHENTICATED" -> {
            val status = obj.objField("status")?.let(::parseSessionStatus) ?: return null
            SignInOutcome.Authenticated(status)
        }
        "RECOVERY_REQUIRED" -> {
            val reason = obj.strField("reason")?.let(RecoveryReason::fromWireName) ?: return null
            SignInOutcome.RecoveryRequired(reason)
        }
        else -> null
    }

    fun parseMediaHandle(obj: Map<String, Any?>): OpaqueMediaHandle? {
        val ownerId = obj.longField("ownerId") ?: return null
        val generation = obj.longField("generation") ?: return null
        val tokenId = obj.longField("tokenId") ?: return null
        val variant = obj.strField("variant")?.let(MediaVariant::fromWireName) ?: return null
        return OpaqueMediaHandle(ownerId, generation, tokenId, variant)
    }

    fun parseMasterPayload(obj: Map<String, Any?>): MasterPayload? {
        return MasterPayload(
            itemType = obj.strField("itemType"),
            width = obj.intField("width"),
            height = obj.intField("height"),
            sizeBytes = obj.longField("sizeBytes"),
            videoComplSizeBytes = obj.longField("videoComplSizeBytes"),
            originalOrientation = obj.intField("originalOrientation"),
            thumbHandle = obj.objField("thumbHandle")?.let(::parseMediaHandle),
            medHandle = obj.objField("medHandle")?.let(::parseMediaHandle),
            originalHandle = obj.objField("originalHandle")?.let(::parseMediaHandle),
            videoComplHandle = obj.objField("videoComplHandle")?.let(::parseMediaHandle),
        )
    }

    fun parsePhotoItem(obj: Map<String, Any?>): PhotoItem? {
        val id = obj.strField("id") ?: return null
        val filename = obj.strField("filename") ?: return null
        val mediaType = obj.strField("mediaType")?.let(MediaType::fromWireName) ?: return null
        val faces = obj.strField("facesMetadata")?.let(BinaryMetadataStatus::fromWireName)
            ?: return null
        val location = obj.strField("locationMetadata")?.let(BinaryMetadataStatus::fromWireName)
            ?: return null
        return PhotoItem(
            id = id,
            masterId = obj.strField("masterId"),
            filename = filename,
            assetDateMs = obj.longField("assetDateMs"),
            addedDateMs = obj.longField("addedDateMs"),
            isFavorite = obj.boolField("isFavorite") ?: false,
            isHidden = obj.boolField("isHidden") ?: false,
            isDeleted = obj.boolField("isDeleted") ?: false,
            dateExpungedMs = obj.longField("dateExpungedMs"),
            duration = obj.longField("duration"),
            orientation = obj.intField("orientation"),
            mediaType = mediaType,
            master = obj.objField("master")?.let(::parseMasterPayload),
            recordChangeTag = obj.strField("recordChangeTag"),
            facesMetadata = faces,
            locationMetadata = location,
        )
    }

    fun parsePhotoPage(obj: Map<String, Any?>): PhotoPage? {
        val ownerId = obj.longField("ownerId") ?: return null
        val generation = obj.longField("generation") ?: return null
        val photosRaw = obj.listField("photos") ?: return null
        val photos = photosRaw.mapNotNull { elem ->
            @Suppress("UNCHECKED_CAST")
            (elem as? Map<String, Any?>)?.let(::parsePhotoItem)
        }
        if (photos.size != photosRaw.size) return null
        val deletedIds = obj.stringListField("deletedIds") ?: return null
        return PhotoPage(
            ownerId = ownerId,
            generation = generation,
            photos = photos,
            deletedIds = deletedIds,
            continuationMarker = obj.strField("continuationMarker"),
            hasMore = obj.boolField("hasMore") ?: return null,
            syncToken = obj.strField("syncToken"),
        )
    }

    fun parsePhotoChangesPage(obj: Map<String, Any?>): PhotoChangesPage? {
        val ownerId = obj.longField("ownerId") ?: return null
        val generation = obj.longField("generation") ?: return null
        val photosRaw = obj.listField("photos") ?: return null
        val photos = photosRaw.mapNotNull { elem ->
            @Suppress("UNCHECKED_CAST")
            (elem as? Map<String, Any?>)?.let(::parsePhotoItem)
        }
        if (photos.size != photosRaw.size) return null
        val deletedIds = obj.stringListField("deletedIds") ?: return null
        return PhotoChangesPage(
            ownerId = ownerId,
            generation = generation,
            photos = photos,
            deletedIds = deletedIds,
            syncToken = obj.strField("syncToken"),
            moreComing = obj.boolField("moreComing") ?: return null,
        )
    }

    fun parseRefreshUrlsResult(obj: Map<String, Any?>): RefreshUrlsResult? {
        val ownerId = obj.longField("ownerId") ?: return null
        val generation = obj.longField("generation") ?: return null
        val handlesObj = obj.objField("handles") ?: return null
        val handles = LinkedHashMap<String, RefreshedMediaHandles>()
        for ((k, v) in handlesObj) {
            @Suppress("UNCHECKED_CAST")
            val entry = v as? Map<String, Any?> ?: return null
            handles[k] = RefreshedMediaHandles(
                thumbHandle = entry.objField("thumbHandle")?.let(::parseMediaHandle),
                medHandle = entry.objField("medHandle")?.let(::parseMediaHandle),
                originalHandle = entry.objField("originalHandle")?.let(::parseMediaHandle),
                videoComplHandle = entry.objField("videoComplHandle")?.let(::parseMediaHandle),
                videoComplSizeBytes = entry.longField("videoComplSizeBytes"),
            )
        }
        val errorsRaw = obj.listField("recordErrors") ?: return null
        val recordErrors = errorsRaw.mapNotNull { elem ->
            @Suppress("UNCHECKED_CAST")
            val m = elem as? Map<String, Any?> ?: return@mapNotNull null
            val name = m.strField("recordName") ?: return@mapNotNull null
            val code = m.strField("serverErrorCode") ?: return@mapNotNull null
            RecordError(name, code)
        }
        if (recordErrors.size != errorsRaw.size) return null
        return RefreshUrlsResult(ownerId, generation, handles, recordErrors)
    }

    fun parseZoneStatus(obj: Map<String, Any?>): ZoneStatus? {
        val zoneName = obj.strField("zoneName") ?: return null
        return ZoneStatus(zoneName = zoneName, syncToken = obj.strField("syncToken"))
    }

    fun parseAlbumsList(obj: Map<String, Any?>): List<Album>? {
        val raw = obj.listField("albums") ?: return null
        val albums = raw.mapNotNull { elem ->
            @Suppress("UNCHECKED_CAST")
            val m = elem as? Map<String, Any?> ?: return@mapNotNull null
            Album(
                id = m.strField("id") ?: return@mapNotNull null,
                name = m.strField("name") ?: return@mapNotNull null,
                kind = m.strField("kind") ?: return@mapNotNull null,
                rawKind = m.longField("rawKind") ?: return@mapNotNull null,
                parentId = m.strField("parentId"),
                position = m.longField("position") ?: return@mapNotNull null,
                sortType = m.longField("sortType"),
                sortAscending = m.boolField("sortAscending") ?: false,
                importedByBundle = m.strField("importedByBundle"),
                recordChangeTag = m.strField("recordChangeTag"),
            )
        }
        return if (albums.size == raw.size) albums else null
    }

    fun parseAlbumAssetsPage(obj: Map<String, Any?>): AlbumAssetsPage? {
        val ownerId = obj.longField("ownerId") ?: return null
        val generation = obj.longField("generation") ?: return null
        val photosRaw = obj.listField("photos") ?: return null
        val photos = photosRaw.mapNotNull { elem ->
            @Suppress("UNCHECKED_CAST")
            (elem as? Map<String, Any?>)?.let(::parsePhotoItem)
        }
        if (photos.size != photosRaw.size) return null
        val relRaw = obj.listField("relations") ?: return null
        val relations = relRaw.mapNotNull { elem ->
            @Suppress("UNCHECKED_CAST")
            val m = elem as? Map<String, Any?> ?: return@mapNotNull null
            AlbumRelation(
                recordName = m.strField("recordName") ?: return@mapNotNull null,
                albumId = m.strField("albumId") ?: return@mapNotNull null,
                assetId = m.strField("assetId") ?: return@mapNotNull null,
                position = m.longField("position") ?: return@mapNotNull null,
                isKeyAsset = m.boolField("isKeyAsset") ?: false,
                recordChangeTag = m.strField("recordChangeTag"),
            )
        }
        if (relations.size != relRaw.size) return null
        val deletedIds = obj.stringListField("deletedIds") ?: return null
        return AlbumAssetsPage(
            ownerId = ownerId,
            generation = generation,
            photos = photos,
            relations = relations,
            deletedIds = deletedIds,
            continuationMarker = obj.strField("continuationMarker"),
            hasMore = obj.boolField("hasMore") ?: return null,
        )
    }

    fun parseRecentlyDeletedIds(obj: Map<String, Any?>): RecentlyDeletedIds? {
        val deletedIds = obj.stringListField("deletedIds") ?: return null
        val pagesFetched = obj.intField("pagesFetched") ?: return null
        return RecentlyDeletedIds(deletedIds = deletedIds, pagesFetched = pagesFetched)
    }

    fun parseLibraryCounts(obj: Map<String, Any?>): LibraryCounts? {
        val map = obj.objField("counts") ?: return null
        val out = LinkedHashMap<String, Long>()
        for ((k, v) in map) {
            val num = (v as? Number)?.toLong() ?: return null
            out[k] = num
        }
        return LibraryCounts(counts = out)
    }

    fun parseDownloadMediaResult(obj: Map<String, Any?>): DownloadMediaResult? {
        val ownerId = obj.longField("ownerId") ?: return null
        val generation = obj.longField("generation") ?: return null
        val artifactKey = obj.strField("artifactKey") ?: return null
        val relativePath = obj.strField("relativePath") ?: return null
        val status = obj.intField("status") ?: return null
        val bytesWritten = obj.longField("bytesWritten") ?: return null
        val publishedToFile = obj.boolField("publishedToFile") ?: return null
        val contentRange = obj.objField("contentRange")?.let { cr ->
            val start = cr.longField("start") ?: return null
            val end = cr.longField("endInclusive") ?: return null
            ContentRange(start = start, endInclusive = end, totalLength = cr.longField("totalLength"))
        }
        return DownloadMediaResult(
            ownerId = ownerId,
            generation = generation,
            artifactKey = artifactKey,
            relativePath = relativePath,
            status = status,
            bytesWritten = bytesWritten,
            contentType = obj.strField("contentType"),
            contentRange = contentRange,
            detectedMagic = obj.strField("detectedMagic")?.let(MediaMagic::fromWireName),
            publishedToFile = publishedToFile,
        )
    }

    // -------------------------------------------------------------------------
    // JSON writer & strict recursive-descent RFC 8259 parser
    // -------------------------------------------------------------------------

    private fun writeValue(sb: StringBuilder, value: Any?) {
        when (value) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (value) "true" else "false")
            is Int, is Long -> sb.append(value.toString())
            is String -> writeString(sb, value)
            is Map<*, *> -> {
                sb.append('{')
                var first = true
                for ((k, v) in value) {
                    if (v == null) continue
                    if (!first) sb.append(',')
                    first = false
                    writeString(sb, k.toString())
                    sb.append(':')
                    writeValue(sb, v)
                }
                sb.append('}')
            }
            is Iterable<*> -> {
                sb.append('[')
                var first = true
                for (elem in value) {
                    if (!first) sb.append(',')
                    first = false
                    writeValue(sb, elem)
                }
                sb.append(']')
            }
            else -> throw IllegalArgumentException("Unsupported JSON value type")
        }
    }

    private fun writeString(sb: StringBuilder, s: String) {
        sb.append('"')
        for (ch in s) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) {
                    sb.append("\\u")
                    sb.append(ch.code.toString(16).padStart(4, '0'))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
    }

    private class CodecException(val code: BridgeErrorCode) : RuntimeException()

    private class Parser(private val src: String) {
        private var pos: Int = 0

        fun parseRootObject(): Map<String, Any?> {
            skipWs()
            val obj = parseObject(0)
            skipWs()
            if (pos != src.length) throw CodecException(BridgeErrorCode.PARSE)
            return obj
        }

        private fun parseValue(depth: Int): Any? {
            if (depth > MAX_DEPTH) throw CodecException(BridgeErrorCode.PARSE)
            skipWs()
            if (pos >= src.length) throw CodecException(BridgeErrorCode.PARSE)
            return when (src[pos]) {
                '{' -> parseObject(depth + 1)
                '[' -> parseArray(depth + 1)
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw CodecException(BridgeErrorCode.PARSE)
            }
        }

        private fun parseObject(depth: Int): Map<String, Any?> {
            expect('{')
            val out = LinkedHashMap<String, Any?>()
            skipWs()
            if (peek('}')) {
                pos++
                return out
            }
            while (true) {
                skipWs()
                val key = parseString()
                skipWs()
                expect(':')
                val value = parseValue(depth)
                out[key] = value
                skipWs()
                if (peek(',')) {
                    pos++
                } else if (peek('}')) {
                    pos++
                    return out
                } else {
                    throw CodecException(BridgeErrorCode.PARSE)
                }
            }
        }

        private fun parseArray(depth: Int): List<Any?> {
            expect('[')
            val out = ArrayList<Any?>()
            skipWs()
            if (peek(']')) {
                pos++
                return out
            }
            while (true) {
                out.add(parseValue(depth))
                skipWs()
                if (peek(',')) {
                    pos++
                } else if (peek(']')) {
                    pos++
                    return out
                } else {
                    throw CodecException(BridgeErrorCode.PARSE)
                }
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> {
                        if (pos >= src.length) throw CodecException(BridgeErrorCode.PARSE)
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) throw CodecException(BridgeErrorCode.PARSE)
                                val hex = src.substring(pos, pos + 4)
                                val code = hex.toIntOrNull(16)
                                    ?: throw CodecException(BridgeErrorCode.PARSE)
                                sb.append(code.toChar())
                                pos += 4
                            }
                            else -> throw CodecException(BridgeErrorCode.PARSE)
                        }
                    }
                    ch.code < 0x20 -> throw CodecException(BridgeErrorCode.PARSE)
                    else -> sb.append(ch)
                }
            }
            throw CodecException(BridgeErrorCode.PARSE)
        }

        private fun parseNumber(): Number {
            val start = pos
            if (peek('-')) pos++
            if (pos >= src.length || src[pos] !in '0'..'9') throw CodecException(BridgeErrorCode.PARSE)
            if (src[pos] == '0') {
                pos++
            } else {
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            var isFloat = false
            if (peek('.')) {
                isFloat = true
                pos++
                if (pos >= src.length || src[pos] !in '0'..'9') throw CodecException(BridgeErrorCode.PARSE)
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            if (peek('e') || peek('E')) {
                isFloat = true
                pos++
                if (peek('+') || peek('-')) pos++
                if (pos >= src.length || src[pos] !in '0'..'9') throw CodecException(BridgeErrorCode.PARSE)
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            val token = src.substring(start, pos)
            return if (isFloat) {
                token.toDoubleOrNull() ?: throw CodecException(BridgeErrorCode.PARSE)
            } else {
                token.toLongOrNull() ?: throw CodecException(BridgeErrorCode.PARSE)
            }
        }

        private fun <T> parseLiteral(literal: String, value: T): T {
            if (!src.startsWith(literal, pos)) throw CodecException(BridgeErrorCode.PARSE)
            pos += literal.length
            return value
        }

        private fun skipWs() {
            while (pos < src.length && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\n' || src[pos] == '\r')) {
                pos++
            }
        }

        private fun peek(c: Char): Boolean = pos < src.length && src[pos] == c

        private fun expect(c: Char) {
            if (!peek(c)) throw CodecException(BridgeErrorCode.PARSE)
            pos++
        }
    }
}

private fun Map<String, Any?>.strField(name: String): String? = this[name] as? String
private fun Map<String, Any?>.boolField(name: String): Boolean? = this[name] as? Boolean
private fun Map<String, Any?>.intField(name: String): Int? = (this[name] as? Number)?.toInt()
private fun Map<String, Any?>.longField(name: String): Long? = (this[name] as? Number)?.toLong()

@Suppress("UNCHECKED_CAST")
private fun Map<String, Any?>.objField(name: String): Map<String, Any?>? =
    this[name] as? Map<String, Any?>

private fun Map<String, Any?>.listField(name: String): List<Any?>? = this[name] as? List<Any?>

private fun Map<String, Any?>.stringListField(name: String): List<String>? {
    val raw = listField(name) ?: return null
    val out = raw.mapNotNull { it as? String }
    return if (out.size == raw.size) out else null
}
