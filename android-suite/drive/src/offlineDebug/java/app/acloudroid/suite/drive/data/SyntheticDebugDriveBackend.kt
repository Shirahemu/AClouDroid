package app.acloudroid.suite.drive.data

import app.acloudroid.suite.drive.model.DriveCursor
import app.acloudroid.suite.drive.model.DriveDebugScenario
import app.acloudroid.suite.drive.model.DriveErrorCode
import app.acloudroid.suite.drive.model.DriveFolderId
import app.acloudroid.suite.drive.model.DriveItem
import app.acloudroid.suite.drive.model.DriveItemKind
import app.acloudroid.suite.drive.model.DriveNodeId
import app.acloudroid.suite.drive.model.DrivePage
import app.acloudroid.suite.drive.model.DrivePreviewCapability
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.model.DriveUiState
import app.acloudroid.suite.drive.storage.DriveSandboxCache
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.zip.CRC32
import java.util.zip.Deflater
import kotlinx.coroutines.delay

/**
 * Deterministic local-only synthetic Drive backend compiled exclusively into `offlineDebug`.
 *
 * Performs zero network I/O and uses strictly synthetic identifiers and payloads so the read-only
 * folder traversal, pagination, details, safe preview, and auth/logout UX can be exercised offline.
 */
class SyntheticDebugDriveBackend(
    private val cache: DriveSandboxCache,
    private val stepDelayMs: Long = 120L,
    private val slowStepDelayMs: Long = 900L,
) : DriveBackendGateway {

    override val isDebugFixtureBackend: Boolean = true

    override val isSignInSupported: Boolean = true

    @Volatile
    private var scenario: DriveDebugScenario = DriveDebugScenario.Normal

    // Each transition gets a fresh identity, even for a second sign-in to the same region.
    private sealed interface FixtureSession {
        class Idle : FixtureSession
        class Challenge(val region: DriveRegion) : FixtureSession
        class Active(val region: DriveRegion) : FixtureSession
    }

    private val session = java.util.concurrent.atomic.AtomicReference<FixtureSession>(FixtureSession.Idle())

    override fun setDebugScenario(scenario: DriveDebugScenario) {
        this.scenario = scenario
    }

    override suspend fun beginSignIn(
        region: DriveRegion,
        accountIdentifier: String,
        password: String,
    ): DriveAuthStepResult {
        val initial = FixtureSession.Idle()
        session.set(initial)
        if (stepDelayMs > 0L) delay(stepDelayMs)
        val trimmedAccount = accountIdentifier.trim()
        if (trimmedAccount.isEmpty() || password.isEmpty()) {
            return DriveAuthStepResult.Failure(DriveErrorCode.InvalidCredentials)
        }
        if (!session.compareAndSet(initial, FixtureSession.Challenge(region))) {
            return DriveAuthStepResult.Failure(DriveErrorCode.SessionExpired)
        }
        return DriveAuthStepResult.TwoFactorChallenge(region)
    }

    override suspend fun submitTwoFactorCode(
        region: DriveRegion,
        code: String,
    ): DriveAuthStepResult {
        val challenge = session.get() as? FixtureSession.Challenge
            ?: return DriveAuthStepResult.Failure(DriveErrorCode.SessionExpired)
        if (challenge.region != region) return DriveAuthStepResult.Failure(DriveErrorCode.SessionExpired)
        if (stepDelayMs > 0L) delay(stepDelayMs)
        if (code.trim() != SYNTHETIC_TWO_FACTOR_CODE) {
            return DriveAuthStepResult.Failure(DriveErrorCode.InvalidTwoFactorCode)
        }
        if (!session.compareAndSet(challenge, FixtureSession.Active(region))) {
            return DriveAuthStepResult.Failure(DriveErrorCode.SessionExpired)
        }
        return DriveAuthStepResult.Authenticated(
            region = region,
            displayLabel = SYNTHETIC_ACCOUNT_LABEL,
            isSyntheticFixture = true,
        )
    }

    override suspend fun signOut() {
        session.set(FixtureSession.Idle())
        if (stepDelayMs > 0L) delay(stepDelayMs / 2L)
    }

    override suspend fun loadFolderPage(
        region: DriveRegion,
        folderId: DriveFolderId,
        cursor: DriveCursor?,
        onProgress: (Float?) -> Unit,
    ): DriveFolderLoadResult {
        val active = session.get() as? FixtureSession.Active
        if (active?.region != region) {
            return DriveFolderLoadResult.Disconnected
        }

        val activeDelay = if (scenario == DriveDebugScenario.SlowLoad) slowStepDelayMs else stepDelayMs
        if (activeDelay > 0L) {
            onProgress(0.25f)
            delay(activeDelay / 2L)
            onProgress(0.75f)
            delay(activeDelay / 2L)
        }

        if (session.get() !== active) return DriveFolderLoadResult.Disconnected
        return when (scenario) {
            DriveDebugScenario.Empty -> DriveFolderLoadResult.Empty
            DriveDebugScenario.Error -> DriveFolderLoadResult.Failure(DriveErrorCode.LoadFailed)
            DriveDebugScenario.Offline -> DriveFolderLoadResult.Offline(
                cachedItems = itemsForFolder(folderId, cursor = null).items.filter { item ->
                    item.cacheKey != null && cache.contains(item.cacheKey)
                },
            )

            DriveDebugScenario.Normal,
            DriveDebugScenario.SlowLoad,
            -> {
                val page = itemsForFolder(folderId, cursor)
                if (page.items.isEmpty() && cursor == null) {
                    DriveFolderLoadResult.Empty
                } else {
                    DriveFolderLoadResult.Success(page)
                }
            }
        }
    }

    override suspend fun loadSafePreview(
        region: DriveRegion,
        item: DriveItem,
    ): DrivePreviewLoadResult {
        val active = session.get() as? FixtureSession.Active
        if (active?.region != region) {
            return DrivePreviewLoadResult.Failure(DriveErrorCode.SessionExpired)
        }
        if (item.kind != DriveItemKind.File || item.previewCapability == DrivePreviewCapability.MetadataOnly) {
            return DrivePreviewLoadResult.Unsupported
        }
        val cacheKey = item.cacheKey
            ?: return DrivePreviewLoadResult.Failure(DriveErrorCode.PreviewFailed)

        val activeDelay = if (scenario == DriveDebugScenario.SlowLoad) slowStepDelayMs else stepDelayMs
        if (activeDelay > 0L) delay(activeDelay)

        if (session.get() !== active) return DrivePreviewLoadResult.Failure(DriveErrorCode.SessionExpired)
        return when (item.previewCapability) {
            DrivePreviewCapability.SafePlainText -> {
                val text = syntheticTextPayload(item.id)
                    ?: return DrivePreviewLoadResult.Failure(DriveErrorCode.PreviewFailed)
                val bytes = text.toByteArray(Charsets.UTF_8)
                if (bytes.size.toLong() > DriveSandboxCache.MAX_TEXT_PREVIEW_BYTES) {
                    return DrivePreviewLoadResult.Failure(DriveErrorCode.PreviewTooLarge)
                }
                cache.putReadOnly(cacheKey, bytes)
                DrivePreviewLoadResult.SafePlainTextReady(cacheKey = cacheKey, truncated = false)
            }

            DrivePreviewCapability.SafeImage -> {
                val pngBytes = syntheticPngPayload(item.id)
                    ?: return DrivePreviewLoadResult.Failure(DriveErrorCode.PreviewFailed)
                if (pngBytes.size.toLong() > DriveSandboxCache.MAX_IMAGE_PREVIEW_BYTES) {
                    return DrivePreviewLoadResult.Failure(DriveErrorCode.PreviewTooLarge)
                }
                cache.putReadOnly(cacheKey, pngBytes)
                DrivePreviewLoadResult.SafeImageReady(cacheKey = cacheKey)
            }

            DrivePreviewCapability.MetadataOnly -> DrivePreviewLoadResult.Unsupported
        }
    }

    private fun itemsForFolder(folderId: DriveFolderId, cursor: DriveCursor?): DrivePage {
        return when (folderId) {
            DriveUiState.ROOT_FOLDER_ID -> {
                if (cursor == null) {
                    DrivePage(
                        folderId = folderId,
                        items = listOf(
                            DriveItem(
                                id = DriveNodeId(FOLDER_PROJECTS_ID.value),
                                parentId = folderId,
                                kind = DriveItemKind.Folder,
                                displayName = "Projects",
                                modifiedEpochMs = 1_760_400_000_000L,
                                modifiedLabel = "Oct 14, 2025",
                                versionTag = "syn-v12",
                            ),
                            DriveItem(
                                id = DriveNodeId(FOLDER_ARCHIVE_ID.value),
                                parentId = folderId,
                                kind = DriveItemKind.Folder,
                                displayName = "Archive",
                                modifiedEpochMs = 1_759_000_000_000L,
                                modifiedLabel = "Sep 28, 2025",
                                versionTag = "syn-v03",
                            ),
                            DriveItem(
                                id = DriveNodeId(FILE_README_ID),
                                parentId = folderId,
                                kind = DriveItemKind.File,
                                displayName = "Checklist.md",
                                sizeBytes = 342L,
                                mimeType = "text/markdown",
                                modifiedEpochMs = 1_760_500_000_000L,
                                modifiedLabel = "Oct 15, 2025",
                                versionTag = "syn-v04",
                                previewCapability = DrivePreviewCapability.SafePlainText,
                                cacheKey = "syn_drive_checklist_md",
                            ),
                            DriveItem(
                                id = DriveNodeId(FILE_DIAGRAM_ID),
                                parentId = folderId,
                                kind = DriveItemKind.File,
                                displayName = "LayoutDiagram.png",
                                sizeBytes = 4_812L,
                                mimeType = "image/png",
                                modifiedEpochMs = 1_760_350_000_000L,
                                modifiedLabel = "Oct 13, 2025",
                                versionTag = "syn-v02",
                                previewCapability = DrivePreviewCapability.SafeImage,
                                cacheKey = "syn_drive_layout_png",
                            ),
                            DriveItem(
                                id = DriveNodeId(FILE_BUNDLE_ID),
                                parentId = folderId,
                                kind = DriveItemKind.File,
                                displayName = "ExportBundle.zip",
                                sizeBytes = 1_248_576L,
                                mimeType = "application/zip",
                                modifiedEpochMs = 1_758_500_000_000L,
                                modifiedLabel = "Sep 22, 2025",
                                versionTag = "syn-v01",
                                previewCapability = DrivePreviewCapability.MetadataOnly,
                            ),
                        ),
                        nextCursor = CURSOR_ROOT_PAGE_2,
                    )
                } else if (cursor == CURSOR_ROOT_PAGE_2) {
                    DrivePage(
                        folderId = folderId,
                        items = listOf(
                            DriveItem(
                                id = DriveNodeId(FILE_LEDGER_ID),
                                parentId = folderId,
                                kind = DriveItemKind.File,
                                displayName = "SampleMetrics.csv",
                                sizeBytes = 198L,
                                mimeType = "text/csv",
                                modifiedEpochMs = 1_758_200_000_000L,
                                modifiedLabel = "Sep 19, 2025",
                                versionTag = "syn-v07",
                                previewCapability = DrivePreviewCapability.SafePlainText,
                                cacheKey = "syn_drive_metrics_csv",
                            ),
                            DriveItem(
                                id = DriveNodeId(FILE_REPORT_HTML_ID),
                                parentId = folderId,
                                kind = DriveItemKind.File,
                                displayName = "StaticReport.html",
                                sizeBytes = 9_216L,
                                mimeType = "text/html",
                                modifiedEpochMs = 1_757_900_000_000L,
                                modifiedLabel = "Sep 15, 2025",
                                versionTag = "syn-v01",
                                previewCapability = DrivePreviewCapability.MetadataOnly,
                            ),
                        ),
                        nextCursor = null,
                    )
                } else {
                    DrivePage(folderId = folderId, items = emptyList(), nextCursor = null)
                }
            }

            FOLDER_PROJECTS_ID -> DrivePage(
                folderId = folderId,
                items = listOf(
                    DriveItem(
                        id = DriveNodeId(FOLDER_SPECS_ID.value),
                        parentId = folderId,
                        kind = DriveItemKind.Folder,
                        displayName = "Specifications",
                        modifiedEpochMs = 1_760_200_000_000L,
                        modifiedLabel = "Oct 11, 2025",
                        versionTag = "syn-v05",
                    ),
                    DriveItem(
                        id = DriveNodeId(FILE_NOTES_ID),
                        parentId = folderId,
                        kind = DriveItemKind.File,
                        displayName = "ArchitectureNotes.txt",
                        sizeBytes = 286L,
                        mimeType = "text/plain",
                        modifiedEpochMs = 1_760_100_000_000L,
                        modifiedLabel = "Oct 10, 2025",
                        versionTag = "syn-v06",
                        previewCapability = DrivePreviewCapability.SafePlainText,
                        cacheKey = "syn_drive_arch_txt",
                    ),
                ),
                nextCursor = null,
            )

            FOLDER_SPECS_ID -> DrivePage(
                folderId = folderId,
                items = listOf(
                    DriveItem(
                        id = DriveNodeId(FILE_SPEC_IMAGE_ID),
                        parentId = folderId,
                        kind = DriveItemKind.File,
                        displayName = "FlowOverview.png",
                        sizeBytes = 4_812L,
                        mimeType = "image/png",
                        modifiedEpochMs = 1_760_000_000_000L,
                        modifiedLabel = "Oct 9, 2025",
                        versionTag = "syn-v01",
                        previewCapability = DrivePreviewCapability.SafeImage,
                        cacheKey = "syn_drive_flow_png",
                    ),
                ),
                nextCursor = null,
            )

            FOLDER_ARCHIVE_ID -> DrivePage(
                folderId = folderId,
                items = emptyList(),
                nextCursor = null,
            )

            else -> DrivePage(folderId = folderId, items = emptyList(), nextCursor = null)
        }
    }

    private fun syntheticTextPayload(id: DriveNodeId): String? = when (id.value) {
        FILE_README_ID -> """
            # Synthetic Offline Checklist

            - Read-only folder traversal verified
            - Bounded pagination cursor active
            - Local preview strictly sandboxed
            - Zero network permissions in offline build
        """.trimIndent()

        FILE_LEDGER_ID -> """
            item,category,status
            alpha,document,verified
            beta,image,verified
            gamma,archive,metadata_only
        """.trimIndent()

        FILE_NOTES_ID -> """
            Synthetic Drive Architecture Note

            This text file is generated locally inside the offlineDebug fixture backend.
            It demonstrates safe plain-text preview inside the app-private cache.
        """.trimIndent()

        else -> null
    }

    private fun syntheticPngPayload(id: DriveNodeId): ByteArray? = when (id.value) {
        FILE_DIAGRAM_ID -> generateSyntheticPng(width = 64, height = 64, primaryRgb = 0x0F5C58, accentRgb = 0x6EE0D4)
        FILE_SPEC_IMAGE_ID -> generateSyntheticPng(width = 64, height = 64, primaryRgb = 0x1E4E79, accentRgb = 0x9AD1F5)
        else -> null
    }

    companion object {
        const val SYNTHETIC_TWO_FACTOR_CODE: String = "123456"
        const val SYNTHETIC_ACCOUNT_LABEL: String = "Synthetic offline demo"

        val FOLDER_PROJECTS_ID: DriveFolderId = DriveFolderId("syn-drive-folder-projects")
        val FOLDER_ARCHIVE_ID: DriveFolderId = DriveFolderId("syn-drive-folder-archive")
        val FOLDER_SPECS_ID: DriveFolderId = DriveFolderId("syn-drive-folder-specs")
        val CURSOR_ROOT_PAGE_2: DriveCursor = DriveCursor("syn-drive-cursor-root-p2")

        const val FILE_README_ID: String = "syn-drive-file-checklist"
        const val FILE_DIAGRAM_ID: String = "syn-drive-file-diagram"
        const val FILE_BUNDLE_ID: String = "syn-drive-file-bundle"
        const val FILE_LEDGER_ID: String = "syn-drive-file-metrics"
        const val FILE_REPORT_HTML_ID: String = "syn-drive-file-report-html"
        const val FILE_NOTES_ID: String = "syn-drive-file-notes"
        const val FILE_SPEC_IMAGE_ID: String = "syn-drive-file-spec-image"

        /**
         * Pure-JVM deterministic PNG generator so both JVM unit tests and Android UI tests
         * receive a valid raster image without relying on network or external assets.
         */
        internal fun generateSyntheticPng(
            width: Int,
            height: Int,
            primaryRgb: Int,
            accentRgb: Int,
        ): ByteArray {
            val pr = (primaryRgb shr 16) and 0xFF
            val pg = (primaryRgb shr 8) and 0xFF
            val pb = primaryRgb and 0xFF
            val ar = (accentRgb shr 16) and 0xFF
            val ag = (accentRgb shr 8) and 0xFF
            val ab = accentRgb and 0xFF

            val raw = ByteArray(height * (1 + width * 3))
            var offset = 0
            for (y in 0 until height) {
                raw[offset++] = 0 // filter type None
                for (x in 0 until width) {
                    val isAccent = ((x / 8) + (y / 8)) % 2 == 0
                    raw[offset++] = (if (isAccent) ar else pr).toByte()
                    raw[offset++] = (if (isAccent) ag else pg).toByte()
                    raw[offset++] = (if (isAccent) ab else pb).toByte()
                }
            }

            val deflater = Deflater()
            deflater.setInput(raw)
            deflater.finish()
            val compressedOut = ByteArrayOutputStream()
            val buf = ByteArray(1024)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                compressedOut.write(buf, 0, n)
            }
            deflater.end()

            val out = ByteArrayOutputStream()
            val data = DataOutputStream(out)
            data.write(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A))

            val ihdr = ByteArrayOutputStream().apply {
                DataOutputStream(this).apply {
                    writeInt(width)
                    writeInt(height)
                    writeByte(8) // bit depth
                    writeByte(2) // RGB truecolor
                    writeByte(0)
                    writeByte(0)
                    writeByte(0)
                }
            }.toByteArray()
            writePngChunk(data, "IHDR", ihdr)
            writePngChunk(data, "IDAT", compressedOut.toByteArray())
            writePngChunk(data, "IEND", ByteArray(0))
            data.flush()
            return out.toByteArray()
        }

        private fun writePngChunk(out: DataOutputStream, type: String, payload: ByteArray) {
            val typeBytes = type.toByteArray(Charsets.US_ASCII)
            out.writeInt(payload.size)
            out.write(typeBytes)
            out.write(payload)
            val crc = CRC32()
            crc.update(typeBytes)
            crc.update(payload)
            out.writeInt(crc.value.toInt())
        }
    }
}
