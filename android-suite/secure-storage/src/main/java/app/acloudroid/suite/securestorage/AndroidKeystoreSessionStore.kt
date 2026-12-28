package app.acloudroid.suite.securestorage

import android.content.Context
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock

/**
 * Process-wide canonical state for a storage directory.
 *
 * Ensures that even if multiple [AndroidKeystoreSessionStore] instances are constructed for the
 * same canonical directory, they share one [ReentrantLock] protecting both Keystore key
 * operations and file operations, one fail-closed [quarantined] flag, and one monotonic [epoch].
 */
internal class CanonicalScopeState {
    val lock: ReentrantLock = ReentrantLock()
    @Volatile var quarantined: Boolean = false
    @Volatile var epoch: Long = 0L
}

internal object CanonicalScopeRegistry {
    private val states = ConcurrentHashMap<String, CanonicalScopeState>()
    private val canonicalStores = ConcurrentHashMap<String, AndroidKeystoreSessionStore>()

    fun canonicalKey(dir: File): String = try {
        dir.canonicalFile.path
    } catch (_: IOException) {
        dir.toPath().toAbsolutePath().normalize().toString()
    }

    fun stateFor(dir: File): CanonicalScopeState =
        states.computeIfAbsent(canonicalKey(dir)) { CanonicalScopeState() }

    fun getOrCreateStore(
        dir: File,
        storeScope: String,
        factory: () -> AndroidKeystoreSessionStore,
    ): AndroidKeystoreSessionStore {
        val key = "${canonicalKey(dir)}|$storeScope"
        return canonicalStores.computeIfAbsent(key) { factory() }
    }

    internal fun queueLengthFor(dir: File): Int = stateFor(dir).lock.queueLength

    internal fun clearInProcessQuarantine(dir: File) {
        stateFor(dir).quarantined = false
    }
}

/**
 * Android Keystore-backed encrypted [SessionStore] compatible with Rust `icloud-session` semantics.
 *
 * Persistence & security contract:
 * - **Strict error separation**:
 *   - [SessionStoreError.WRITE_FAILED] is returned ONLY when it is proven that no replace/commit
 *     occurred and any prior committed record remains unchanged.
 *   - [SessionStoreError.COMMIT_UNCERTAIN] is returned whenever an irreversible replace may have
 *     occurred, post-rename `fsync(dir)` failed, removing the durable intent marker failed, or
 *     any commit durability doubt exists. A confirmed durable replace+disarm is never downgraded
 *     to `WRITE_FAILED` by a post-block lock-close error.
 * - **Durable intent marker (`commit.intent`)**: armed durably (`fsync(file)` + `ATOMIC_MOVE` +
 *   `fsync(dir)`) BEFORE replacing `session.v1.enc`; if pre-arming fails, replace is NEVER
 *   executed. Cleared ONLY after durable replace confirmation; deletion failure enters
 *   fail-closed quarantine and returns `COMMIT_UNCERTAIN`.
 * - **Fail-closed pending check without decrypt**: any pending `cleanup.pending` or `commit.intent`,
 *   in-process quarantine, or probe error fails closed without calling `decrypt()` and without
 *   auto-creating a Keystore key.
 * - **Independent key destruction on uncertain commit and cleanup failures**: on uncertain commit,
 *   `markCleanupPending` failure, or `completeCleanup` failure (marker write or file delete),
 *   Keystore key destruction + absence verification (`!hasKey()`) is still independently attempted.
 *   Cleanup returns `Success` ONLY when all file deletions, key absence verification, and dir
 *   fsyncs are durably confirmed. If all persistent barriers fail simultaneously, post-process-death
 *   guarantees are NOT claimed; the first-APK [ColdStartCleanupGate] starts closed and blocks
 *   sign-in until verified cleanup succeeds.
 * - **Single-owner & stable cross-process lock**: shared canonical `ReentrantLock` plus exclusive
 *   POSIX `FileLock` on a stable parent-anchored lock file (`noBackupFilesDir`), eliminating the
 *   missing-`storageDir` cross-process race window between cleanup and create/save.
 */
class AndroidKeystoreSessionStore internal constructor(
    private val storageDir: File,
    private val scopeContext: ByteArray,
    private val cipherProvider: AeadCipherProvider,
    private val fileOps: FileStorageOps,
    private val lockFile: File = defaultStableLockFile(storageDir),
) : SessionStore {
    private val scopeState: CanonicalScopeState = CanonicalScopeRegistry.stateFor(storageDir)

    private val sessionFile: File = File(storageDir, SESSION_FILE_NAME)
    private val intentMarkerFile: File = File(storageDir, INTENT_MARKER_FILE_NAME)
    private val cleanupMarkerFile: File = File(storageDir, CLEANUP_MARKER_FILE_NAME)

    /**
     * Returns the current monotonic lifecycle epoch of this canonical scope.
     *
     * Advanced on every durably committed save, cleanup mark, and completed cleanup so stale
     * cleanup retries scoped to an older epoch cannot disturb a newer session.
     */
    fun currentEpoch(): Long {
        scopeState.lock.lock()
        return try {
            scopeState.epoch
        } finally {
            scopeState.lock.unlock()
        }
    }

    override fun saveAtomic(record: StoredSessionRecord): SessionStoreResult<Unit> {
        if (record.isClosed()) {
            return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
        }
        val plaintext = SessionPayloadCodec.encode(record)
            ?: return SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)

        // Explicit commit-phase markers held under continuous canonical lock so post-block
        // OS lock close failures NEVER misclassify a durably confirmed commit or an uncertain
        // commit as WRITE_FAILED, and never perform un-locked destructive fallbacks.
        scopeState.lock.lock()
        try {
            var commitUncertainReached = false
            var commitDurablyConfirmed = false

            return try {
                fileOps.withProcessLock(lockFile) {
                    if (isBlockedByPendingMarkerLocked()) {
                        return@withProcessLock SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
                    }

                    // Step 1: Encrypt and pack envelope before touching target files.
                    var builtHeader: ByteArray? = null
                    val encrypted = cipherProvider.encrypt(plaintext) { iv ->
                        val header = SessionEnvelope.buildHeader(iv)
                        builtHeader = header
                        SessionEnvelope.buildAad(header, scopeContext)
                    }
                    val header = builtHeader
                        ?: return@withProcessLock SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
                    if (encrypted.iv.size != SessionEnvelope.GCM_IV_BYTES ||
                        encrypted.ciphertextWithTag.size < SessionEnvelope.GCM_TAG_BYTES
                    ) {
                        return@withProcessLock SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
                    }
                    val envelope = SessionEnvelope.pack(header, encrypted.ciphertextWithTag)

                    // Step 2: Durably write and fsync the staging session file (prior record untouched).
                    val tempSessionFile = createTempFile()
                    fileOps.writeStagingFileDurable(storageDir, tempSessionFile, envelope)

                    // Step 3: Pre-arm durable intent marker BEFORE any irreversible replace.
                    // If pre-arming fails, NEVER execute the replace of session.v1.enc.
                    val tempIntentFile = createTempFile()
                    try {
                        fileOps.writeAtomicDurable(
                            dir = storageDir,
                            targetFile = intentMarkerFile,
                            tempFile = tempIntentFile,
                            bytes = INTENT_MARKER_PAYLOAD,
                        )
                    } catch (_: PostRenameSyncException) {
                        fileOps.deleteBestEffort(storageDir, tempSessionFile)
                        // Intent marker is on disk with uncertain dir fsync; try to cleanly disarm it.
                        return@withProcessLock try {
                            fileOps.deleteIfExistsDurable(storageDir, intentMarkerFile)
                            SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
                        } catch (_: Exception) {
                            commitUncertainReached = true
                            enterUncertainCommitQuarantineLocked()
                            SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN)
                        }
                    } catch (_: Exception) {
                        fileOps.deleteBestEffort(storageDir, tempSessionFile)
                        return@withProcessLock SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
                    }

                    // Step 4: Irreversible replace of session.v1.enc + dir fsync.
                    // From this point on, any failure leaves commit outcome uncertain -> COMMIT_UNCERTAIN.
                    commitUncertainReached = true
                    try {
                        fileOps.replaceAtomicallyDurable(storageDir, tempSessionFile, sessionFile)
                    } catch (_: Exception) {
                        enterUncertainCommitQuarantineLocked()
                        return@withProcessLock SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN)
                    }

                    // Step 5: Remove durable intent marker ONLY after durable replace confirmation.
                    // Any failure or dir-fsync uncertainty removing intent -> quarantine + COMMIT_UNCERTAIN.
                    try {
                        fileOps.deleteIfExistsDurable(storageDir, intentMarkerFile)
                    } catch (_: Exception) {
                        enterUncertainCommitQuarantineLocked()
                        return@withProcessLock SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN)
                    }

                    // Both replace and intent disarm are durably confirmed on disk.
                    commitDurablyConfirmed = true
                    scopeState.epoch += 1L
                    sweepStaleTempFilesBestEffort()
                    SessionStoreResult.Success(Unit)
                }
            } catch (_: Exception) {
                when {
                    commitDurablyConfirmed -> {
                        // Replace + intent disarm were already durably confirmed on disk;
                        // a post-block lock/channel release failure must NOT be turned into WRITE_FAILED.
                        SessionStoreResult.Success(Unit)
                    }
                    commitUncertainReached -> {
                        // Still holding canonical lock continuously: ensure in-process quarantine
                        // without running new destructive ops outside the OS lock.
                        scopeState.quarantined = true
                        SessionStoreResult.Failure(SessionStoreError.COMMIT_UNCERTAIN)
                    }
                    else -> {
                        // Proven pre-replace failure: prior committed record is untouched.
                        SessionStoreResult.Failure(SessionStoreError.WRITE_FAILED)
                    }
                }
            }
        } finally {
            scopeState.lock.unlock()
            plaintext.fill(0)
        }
    }

    override fun load(): SessionStoreResult<StoredSessionRecord?> {
        return try {
            withExclusiveLock {
                // Any pending cleanup/intent marker or quarantine fails closed WITHOUT decrypting.
                if (isBlockedByPendingMarkerLocked()) {
                    return@withExclusiveLock SessionStoreResult.Success(null)
                }
                val raw = fileOps.readBounded(sessionFile, SessionEnvelope.MAX_ENVELOPE_BYTES)
                    ?: return@withExclusiveLock SessionStoreResult.Success(null)
                val parsed = SessionEnvelope.parse(raw)
                    ?: return@withExclusiveLock SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
                val aad = SessionEnvelope.buildAad(parsed.header, scopeContext)
                val plaintext = cipherProvider.decrypt(parsed.iv, aad, parsed.ciphertextWithTag)
                try {
                    val record = SessionPayloadCodec.decode(plaintext)
                        ?: return@withExclusiveLock SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
                    SessionStoreResult.Success(record)
                } finally {
                    plaintext.fill(0)
                }
            }
        } catch (_: Exception) {
            SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
        }
    }

    override fun markCleanupPending(): SessionStoreResult<Unit> {
        scopeState.lock.lock()
        try {
            var durablyMarked = false
            return try {
                fileOps.withProcessLock(lockFile) {
                    // Fail-closed in-process immediately so even if persisting the marker fails,
                    // this process will not restore or accept new saves until completeCleanup succeeds.
                    scopeState.quarantined = true
                    scopeState.epoch += 1L

                    try {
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
                        fileOps.deleteIfExistsDurable(storageDir, intentMarkerFile)
                        deleteAllTempFilesStrict()
                        durablyMarked = true
                        SessionStoreResult.Success(Unit)
                    } catch (_: Exception) {
                        // Holding BOTH canonical lock and OS lock: safe to best-effort delete files
                        // and independently destroy Keystore key with absence check.
                        scopeState.quarantined = true
                        fileOps.deleteBestEffort(storageDir, sessionFile)
                        fileOps.deleteBestEffort(storageDir, intentMarkerFile)
                        destroyKeyBestEffortLocked()
                        SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED)
                    }
                }
            } catch (_: Exception) {
                if (durablyMarked) {
                    // Durable cleanup marker and deletions already confirmed; post-block OS lock
                    // close failure must not trigger another destructive attempt.
                    SessionStoreResult.Success(Unit)
                } else {
                    // OS lock open/close failed before durable confirmation: fail closed in-process
                    // under continuous canonical lock without running un-locked destructive ops.
                    scopeState.quarantined = true
                    SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED)
                }
            }
        } finally {
            scopeState.lock.unlock()
        }
    }

    override fun completeCleanup(): SessionStoreResult<Unit> =
        completeCleanupInternal(expectedEpoch = null).let { outcome ->
            when (outcome) {
                is SessionStoreResult.Success -> SessionStoreResult.Success(Unit)
                is SessionStoreResult.Failure -> outcome
            }
        }

    /**
     * Completes cleanup ONLY if the store's current epoch still matches [expectedEpoch].
     *
     * Returns `Success(false)` without touching disk, OS lock, or Keystore if a newer epoch is
     * already active, ensuring a stale failure/retry from an older epoch can never corrupt a newer session.
     */
    fun completeCleanupIfEpoch(expectedEpoch: Long): SessionStoreResult<Boolean> =
        completeCleanupInternal(expectedEpoch = expectedEpoch)

    private fun completeCleanupInternal(expectedEpoch: Long?): SessionStoreResult<Boolean> {
        scopeState.lock.lock()
        try {
            // Check stale epoch under continuous canonical lock BEFORE acquiring OS lock:
            // stale epoch is a pure no-op and must never quarantine or touch disk/key.
            if (expectedEpoch != null && scopeState.epoch != expectedEpoch) {
                return SessionStoreResult.Success(false)
            }

            var durablyCompleted = false
            return try {
                fileOps.withProcessLock(lockFile) {
                    if (expectedEpoch != null && scopeState.epoch != expectedEpoch) {
                        return@withProcessLock SessionStoreResult.Success(false)
                    }

                    try {
                        val dirPresence = fileOps.probeDirectory(storageDir)
                        if (dirPresence == DirPresence.NON_DIRECTORY) {
                            throw IOException("Storage path is not a directory")
                        }
                        val hasSession = if (dirPresence == DirPresence.ABSENT) {
                            false
                        } else {
                            when (fileOps.probe(sessionFile)) {
                                FilePresence.ABSENT -> false
                                FilePresence.REGULAR_FILE -> true
                                FilePresence.NON_REGULAR_ENTRY -> throw IOException("Session path is not a regular file")
                            }
                        }
                        val hasIntent = if (dirPresence == DirPresence.ABSENT) {
                            false
                        } else {
                            when (fileOps.probe(intentMarkerFile)) {
                                FilePresence.ABSENT -> false
                                FilePresence.REGULAR_FILE -> true
                                FilePresence.NON_REGULAR_ENTRY -> throw IOException("Intent path is not a regular file")
                            }
                        }
                        val hasMarker = if (dirPresence == DirPresence.ABSENT) {
                            false
                        } else {
                            when (fileOps.probe(cleanupMarkerFile)) {
                                FilePresence.ABSENT -> false
                                FilePresence.REGULAR_FILE -> true
                                FilePresence.NON_REGULAR_ENTRY -> throw IOException("Marker path is not a regular file")
                            }
                        }

                        // If any session/intent artifact exists without cleanup.pending, durably persist
                        // cleanup.pending before deleting anything so a mid-cleanup failure stays fail closed.
                        if ((hasSession || hasIntent) && !hasMarker) {
                            scopeState.quarantined = true
                            val markerTemp = createTempFile()
                            fileOps.writeAtomicDurable(
                                dir = storageDir,
                                targetFile = cleanupMarkerFile,
                                tempFile = markerTemp,
                                bytes = CLEANUP_MARKER_PAYLOAD,
                            )
                        }

                        // Remove all ciphertext, intent, and staging files, destroy the Keystore alias,
                        // and verify key absence BEFORE deleting cleanup.pending.
                        fileOps.deleteIfExistsDurable(storageDir, sessionFile)
                        fileOps.deleteIfExistsDurable(storageDir, intentMarkerFile)
                        deleteAllTempFilesStrict()
                        cipherProvider.deleteKey()
                        if (cipherProvider.hasKey()) {
                            throw AeadCryptoException()
                        }
                        if (fileOps.probeDirectory(storageDir) == DirPresence.DIRECTORY) {
                            fileOps.fsyncDirectory(storageDir)
                        }
                        fileOps.deleteIfExistsDurable(storageDir, cleanupMarkerFile)

                        scopeState.quarantined = false
                        scopeState.epoch += 1L
                        durablyCompleted = true
                        SessionStoreResult.Success(true)
                    } catch (_: Exception) {
                        // Holding BOTH canonical lock and OS lock: quarantine in-process immediately,
                        // best-effort remove ciphertext/intent, and independently destroy Keystore key
                        // with absence check, while returning CLEANUP_FAILED until durable cleanup confirms.
                        scopeState.quarantined = true
                        fileOps.deleteBestEffort(storageDir, sessionFile)
                        fileOps.deleteBestEffort(storageDir, intentMarkerFile)
                        destroyKeyBestEffortLocked()
                        SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED)
                    }
                }
            } catch (_: Exception) {
                if (durablyCompleted) {
                    // Cleanup was already durably confirmed; post-block OS lock close failure must
                    // NOT trigger a new destructive attempt or re-quarantine the clean scope.
                    SessionStoreResult.Success(true)
                } else {
                    // OS lock open/close failed before durable completion for a relevant cleanup:
                    // fail closed with in-process quarantine under continuous canonical lock,
                    // without running destructive fallback outside the OS lock.
                    scopeState.quarantined = true
                    SessionStoreResult.Failure(SessionStoreError.CLEANUP_FAILED)
                }
            }
        } finally {
            scopeState.lock.unlock()
        }
    }

    override fun isCleanupPending(): SessionStoreResult<Boolean> {
        return try {
            withExclusiveLock {
                SessionStoreResult.Success(isBlockedByPendingMarkerLocked())
            }
        } catch (_: Exception) {
            SessionStoreResult.Failure(SessionStoreError.READ_FAILED)
        }
    }

    private fun <T> withExclusiveLock(block: () -> T): T {
        scopeState.lock.lock()
        try {
            return fileOps.withProcessLock(lockFile, block)
        } finally {
            scopeState.lock.unlock()
        }
    }

    @Throws(IOException::class)
    private fun isBlockedByPendingMarkerLocked(): Boolean {
        when (fileOps.probeDirectory(storageDir)) {
            DirPresence.ABSENT -> return scopeState.quarantined
            DirPresence.NON_DIRECTORY -> throw IOException("Storage path is not a directory")
            DirPresence.DIRECTORY -> Unit
        }
        val cleanupPresence = fileOps.probe(cleanupMarkerFile)
        if (cleanupPresence == FilePresence.NON_REGULAR_ENTRY) {
            throw IOException("Cleanup marker is not a regular file")
        }
        val intentPresence = fileOps.probe(intentMarkerFile)
        if (intentPresence == FilePresence.NON_REGULAR_ENTRY) {
            throw IOException("Intent marker is not a regular file")
        }
        return cleanupPresence == FilePresence.REGULAR_FILE ||
            intentPresence == FilePresence.REGULAR_FILE ||
            scopeState.quarantined
    }

    /**
     * Fail-closed quarantine after an uncertain commit:
     * 1. Sets in-process quarantine immediately.
     * 2. Best-effort writes `cleanup.pending`.
     * 3. Best-effort deletes `session.v1.enc` and staging temp files.
     * 4. Independently attempts Keystore key destruction + absence verification even if
     *    both marker-write and file-delete failed.
     */
    private fun enterUncertainCommitQuarantineLocked() {
        scopeState.quarantined = true

        // 1. Best-effort durable cleanup marker.
        fileOps.writeQuarantineMarkerBestEffort(
            dir = storageDir,
            targetFile = cleanupMarkerFile,
            tempFile = createTempFile(),
            bytes = CLEANUP_MARKER_PAYLOAD,
        )

        // 2. Best-effort delete ciphertext and staging files.
        fileOps.deleteBestEffort(storageDir, sessionFile)
        try {
            val temps = fileOps.listTempFiles(storageDir, TEMP_PREFIX, TEMP_SUFFIX)
            for (temp in temps) {
                fileOps.deleteBestEffort(storageDir, temp)
            }
        } catch (_: Exception) {
            // Continue to independent key destruction.
        }

        // 3. Independent Keystore key destruction + absence check regardless of filesystem failures.
        destroyKeyBestEffortLocked()
    }

    private fun destroyKeyBestEffortLocked() {
        try {
            cipherProvider.deleteKey()
            cipherProvider.hasKey()
        } catch (_: Exception) {
            // Key destruction could not be confirmed; caller receives COMMIT_UNCERTAIN or
            // CLEANUP_FAILED, and post-process-death guarantee is NOT claimed when all barriers fail.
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
        internal const val INTENT_MARKER_FILE_NAME: String = "commit.intent"
        internal const val CLEANUP_MARKER_FILE_NAME: String = "cleanup.pending"
        internal const val TEMP_PREFIX: String = ".tmp."
        internal const val TEMP_SUFFIX: String = ".staging"

        private const val MAX_SCOPE_LENGTH: Int = 48
        private val INTENT_MARKER_PAYLOAD: ByteArray =
            "ACSS_COMMIT_INTENT_V1".toByteArray(Charsets.UTF_8)
        private val CLEANUP_MARKER_PAYLOAD: ByteArray =
            "ACSS_CLEANUP_PENDING_V1".toByteArray(Charsets.UTF_8)

        /**
         * Returns the canonical single-owner per-app [AndroidKeystoreSessionStore] rooted in
         * `context.noBackupFilesDir`.
         *
         * Repeated calls for the same canonical directory and [storeScope] return the same
         * process-wide owner instance, and cross-process locking uses a stable lock file directly
         * in `noBackupFilesDir` (which always exists before `storageDir` is created).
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
            val stableLockFile = File(noBackupRoot, ".acloudroid_secure_session.$storeScope.lock")
            val keyAlias = "app.acloudroid.suite.securestorage.v1.$storeScope"
            val scopeContext = buildScopeContext(storeScope)
            return CanonicalScopeRegistry.getOrCreateStore(storageDir, storeScope) {
                AndroidKeystoreSessionStore(
                    storageDir = storageDir,
                    scopeContext = scopeContext,
                    cipherProvider = AndroidKeystoreAeadProvider(keyAlias),
                    fileOps = PosixFileStorageOps(),
                    lockFile = stableLockFile,
                )
            }
        }

        internal fun defaultStableLockFile(storageDir: File): File {
            val canonical = CanonicalScopeRegistry.canonicalKey(storageDir)
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(canonical.toByteArray(Charsets.UTF_8))
            val hexDigits = "0123456789abcdef"
            val hex = StringBuilder(16)
            for (i in 0 until 8) {
                val b = digest[i].toInt() and 0xFF
                hex.append(hexDigits[b ushr 4])
                hex.append(hexDigits[b and 0x0F])
            }
            var anchor: File? = storageDir.absoluteFile.parentFile
            while (anchor != null && !anchor.isDirectory) {
                anchor = anchor.parentFile
            }
            val lockParent = anchor ?: storageDir.absoluteFile
            return File(lockParent, ".acss-$hex.lock")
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
