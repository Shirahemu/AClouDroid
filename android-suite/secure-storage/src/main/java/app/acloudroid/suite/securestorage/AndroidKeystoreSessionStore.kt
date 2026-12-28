package app.acloudroid.suite.securestorage

import android.content.Context
import java.io.File
import java.util.UUID

/**
 * Android Keystore-backed encrypted [SessionStore] compatible with Rust `icloud-session` semantics.
 *
 * Security invariants:
 * - **Per-app key**: AES-256-GCM key stored in `AndroidKeyStore` under an isolated alias;
 *   never exported or shared across apps.
 * - **Fresh nonce & authenticated versioned envelope**: every [saveAtomic] generates a fresh
 *   12-byte Keystore IV and authenticates the versioned header + storage scope as GCM AAD.
 * - **Private no-backup location**: persists only ciphertext and the durable cleanup marker
 *   under `context.noBackupFilesDir`.
 * - **Atomic durable writes & durable cleanup marker**: temp write -> `fsync` -> `ATOMIC_MOVE`
 *   -> parent dir `fsync`. [markCleanupPending] durably writes the marker before wiping data;
 *   [completeCleanup] deletes ciphertext, temp files, and the Keystore key before removing the
 *   marker.
 * - **Fail closed**: any crypto, Keystore unavailability/invalidation, envelope corruption,
 *   or filesystem error fails closed with a structured, non-sensitive [SessionStoreError].
 * - **Zero logs / export / network / third-party SDKs**: never logs secrets, errors, or paths.
 */
class AndroidKeystoreSessionStore internal constructor(
    private val storageDir: File,
    private val scopeContext: ByteArray,
    private val cipherProvider: AeadCipherProvider,
    private val fileOps: FileStorageOps,
) : SessionStore {
    private val lock = Any()

    private val sessionFile: File = File(storageDir, SESSION_FILE_NAME)
    private val cleanupMarkerFile: File = File(storageDir, CLEANUP_MARKER_FILE_NAME)

    override fun saveAtomic(record: StoredSessionRecord): SessionStoreResult<Unit> = synchronized(lock) {
        if (record.isClosed()) {
            return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
        }
        val plaintext = SessionPayloadCodec.encode(record)
            ?: return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)

        return try {
            if (fileOps.exists(cleanupMarkerFile)) {
                return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
            }

            var builtHeader: ByteArray? = null
            val encrypted = cipherProvider.encrypt(plaintext) { iv ->
                val header = SessionEnvelope.buildHeader(iv)
                builtHeader = header
                SessionEnvelope.buildAad(header, scopeContext)
            }
            val header = builtHeader
                ?: return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
            if (encrypted.iv.size != SessionEnvelope.GCM_IV_BYTES ||
                encrypted.ciphertextWithTag.size < SessionEnvelope.GCM_TAG_BYTES
            ) {
                return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
            }

            val envelope = SessionEnvelope.pack(header, encrypted.ciphertextWithTag)
            val tempFile = createTempFile()
            fileOps.writeAtomicDurable(storageDir, sessionFile, tempFile, envelope)
            sweepStaleTempFilesBestEffort()
            SessionStoreResult.Success(Unit)
        } catch (_: Exception) {
            SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
        } finally {
            plaintext.fill(0)
        }
    }

    override fun load(): SessionStoreResult<StoredSessionRecord?> = synchronized(lock) {
        return try {
            if (fileOps.exists(cleanupMarkerFile)) {
                return SessionStoreResult.Success(null)
            }
            val raw = fileOps.readBounded(sessionFile, SessionEnvelope.MAX_ENVELOPE_BYTES)
                ?: return SessionStoreResult.Success(null)
            val parsed = SessionEnvelope.parse(raw)
                ?: return SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
            val aad = SessionEnvelope.buildAad(parsed.header, scopeContext)
            val plaintext = cipherProvider.decrypt(parsed.iv, aad, parsed.ciphertextWithTag)
            try {
                val record = SessionPayloadCodec.decode(plaintext)
                    ?: return SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
                SessionStoreResult.Success(record)
            } finally {
                plaintext.fill(0)
            }
        } catch (_: Exception) {
            SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
        }
    }

    override fun markCleanupPending(): SessionStoreResult<Unit> = synchronized(lock) {
        return try {
            // Persist the durable cleanup marker BEFORE removing session files so any crash
            // or interruption mid-logout fails closed across process restarts.
            val markerTemp = createTempFile()
            fileOps.writeAtomicDurable(
                dir = storageDir,
                targetFile = cleanupMarkerFile,
                tempFile = markerTemp,
                bytes = CLEANUP_MARKER_PAYLOAD,
            )
            fileOps.deleteIfExistsDurable(storageDir, sessionFile)
            deleteAllTempFilesStrict()
            SessionStoreResult.Success(Unit)
        } catch (_: Exception) {
            SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED)
        }
    }

    override fun completeCleanup(): SessionStoreResult<Unit> = synchronized(lock) {
        return try {
            // If session ciphertext exists without a cleanup marker, durably persist the marker
            // before deleting anything so a mid-cleanup failure (e.g. Keystore unavailable during
            // key deletion) still fails closed with CleanupPending across process restarts.
            if (fileOps.exists(sessionFile) && !fileOps.exists(cleanupMarkerFile)) {
                val markerTemp = createTempFile()
                fileOps.writeAtomicDurable(
                    dir = storageDir,
                    targetFile = cleanupMarkerFile,
                    tempFile = markerTemp,
                    bytes = CLEANUP_MARKER_PAYLOAD,
                )
            }
            // Remove all session artifacts and the per-app Keystore key BEFORE deleting the
            // durable cleanup marker so any failure keeps CleanupPending active for retry.
            fileOps.deleteIfExistsDurable(storageDir, sessionFile)
            deleteAllTempFilesStrict()
            cipherProvider.deleteKey()
            if (fileOps.exists(storageDir)) {
                fileOps.fsyncDirectory(storageDir)
            }
            fileOps.deleteIfExistsDurable(storageDir, cleanupMarkerFile)
            SessionStoreResult.Success(Unit)
        } catch (_: Exception) {
            SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED)
        }
    }

    override fun isCleanupPending(): SessionStoreResult<Boolean> = synchronized(lock) {
        return try {
            SessionStoreResult.Success(fileOps.exists(cleanupMarkerFile))
        } catch (_: Exception) {
            SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
        }
    }

    private fun createTempFile(): File =
        File(storageDir, "$TEMP_PREFIX${UUID.randomUUID()}$TEMP_SUFFIX")

    private fun deleteAllTempFilesStrict() {
        val temps = fileOps.listTempFiles(storageDir, TEMP_PREFIX, TEMP_SUFFIX)
        for (temp in temps) {
            fileOps.deleteIfExistsDurable(storageDir, temp)
        }
    }

    private fun sweepStaleTempFilesBestEffort() {
        try {
            val temps = fileOps.listTempFiles(storageDir, TEMP_PREFIX, TEMP_SUFFIX)
            for (temp in temps) {
                try {
                    fileOps.deleteIfExistsDurable(storageDir, temp)
                } catch (_: Exception) {
                    // Best effort after committed save succeeded.
                }
            }
        } catch (_: Exception) {
            // Best effort after committed save succeeded.
        }
    }

    companion object {
        const val DEFAULT_SCOPE: String = "default"
        internal const val ROOT_SUBDIR: String = "acloudroid_secure_session"
        internal const val SESSION_FILE_NAME: String = "session.v1.enc"
        internal const val CLEANUP_MARKER_FILE_NAME: String = "cleanup.pending"
        internal const val TEMP_PREFIX: String = ".tmp."
        internal const val TEMP_SUFFIX: String = ".staging"

        private const val MAX_SCOPE_LENGTH: Int = 48
        private val CLEANUP_MARKER_PAYLOAD: ByteArray =
            "ACSS_CLEANUP_PENDING_V1".toByteArray(Charsets.UTF_8)

        /**
         * Creates a per-app [AndroidKeystoreSessionStore] rooted in `context.noBackupFilesDir`.
         *
         * @param context Android context; [Context.getApplicationContext] is used.
         * @param storeScope Isolated scope identifier (`[A-Za-z0-9._-]`, 1..48 chars, no `..`).
         * @throws IllegalArgumentException if [storeScope] is invalid.
         * @throws IllegalStateException if `noBackupFilesDir` is unavailable.
         */
        fun create(
            context: Context,
            storeScope: String = DEFAULT_SCOPE,
        ): AndroidKeystoreSessionStore {
            require(isValidStoreScope(storeScope)) { "Invalid storeScope identifier" }
            val appContext = context.applicationContext ?: context
            val noBackupRoot = appContext.noBackupFilesDir
                ?: throw IllegalStateException("Android noBackupFilesDir is unavailable")
            val storageDir = File(File(noBackupRoot, ROOT_SUBDIR), storeScope)
            val keyAlias = "app.acloudroid.suite.securestorage.v1.$storeScope"
            val scopeContext = buildScopeContext(storeScope)
            return AndroidKeystoreSessionStore(
                storageDir = storageDir,
                scopeContext = scopeContext,
                cipherProvider = AndroidKeystoreAeadProvider(keyAlias),
                fileOps = PosixFileStorageOps(),
            )
        }

        internal fun buildScopeContext(storeScope: String): ByteArray =
            "app.acloudroid.suite.securestorage:v1:$storeScope".toByteArray(Charsets.UTF_8)

        internal fun isValidStoreScope(scope: String): Boolean {
            if (scope.isEmpty() || scope.length > MAX_SCOPE_LENGTH) return false
            if (scope == "." || scope == ".." || scope.contains("..")) return false
            for (ch in scope) {
                val ok = (ch in '0'..'9') ||
                    (ch in 'A'..'Z') ||
                    (ch in 'a'..'z') ||
                    ch == '.' ||
                    ch == '-' ||
                    ch == '_'
                if (!ok) return false
            }
            return true
        }
    }
}
