package app.acloudroid.suite.drive.data

import android.content.Context
import app.acloudroid.suite.drive.model.*
import app.acloudroid.suite.jnibridge.*
import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.integration.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** Native fixture path only. Release/live factories never reference this class. */
internal class ScopedNativeDriveBackend(private val context: Context) : DriveBackendGateway {
    override val isDebugFixtureBackend = true
    override val isSignInSupported = true
    private val mutex = Mutex()
    @Volatile private var store: ScopedSecureStorage? = null
    private var client: JniBridgeClient? = null
    private var generation = 0L
    private var pendingRegion: DriveRegion? = null
    private var activeRegion: DriveRegion? = null
    @Volatile private var cleanup = DriveCleanupOutcome.Uncertain
    // Scope is per package, across regions. No persisted session is restored.
    override fun inspectStartupStorageState() = DriveStartupStorageState.RequiresCleanup
    override fun clearPreviousSessionArtifacts(): DriveCleanupOutcome {
        val old = store
        if (old != null) return cleanup
        val candidate = ScopedSecureStorage.create(context,SecureService.DRIVE,SessionRegion.GLOBAL).getOrNull()
            ?: return DriveCleanupOutcome.Uncertain
        return candidate.use {
            if (candidate.coordinator.runColdStartCleanup().isSuccess) {
                cleanup = DriveCleanupOutcome.ConfirmedClean
                cleanup
            } else DriveCleanupOutcome.Uncertain
        }
    }

    override suspend fun beginSignIn(region: DriveRegion, accountIdentifier: String, password: String): DriveAuthStepResult =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                if (store != null || cleanup != DriveCleanupOutcome.ConfirmedClean ||
                    accountIdentifier != "syn-demo" || password != "syn-pass") {
                    DriveAuthStepResult.Failure(DriveErrorCode.InvalidCredentials)
                } else {
                    pendingRegion = region
                    DriveAuthStepResult.TwoFactorChallenge(region)
                }
            }
        }

    override suspend fun submitTwoFactorCode(region: DriveRegion, code: String): DriveAuthStepResult {
        try {
            return withContext(Dispatchers.IO) {
                mutex.withLock {
                    if (pendingRegion != region || code != "123456") return@withLock DriveAuthStepResult.Failure(DriveErrorCode.InvalidTwoFactorCode)
                    pendingRegion = null
                    val sr = if (region == DriveRegion.Global) SessionRegion.GLOBAL else SessionRegion.MAINLAND_CHINA
                    val br = if (region == DriveRegion.Global) BridgeRegion.GLOBAL else BridgeRegion.MAINLAND_CHINA
                    val owner = ScopedSecureStorage.create(context,SecureService.DRIVE,sr).getOrNull()
                        ?: return@withLock DriveAuthStepResult.Failure(DriveErrorCode.StartupStorageUncertain)
                    store = owner
                    cleanup = DriveCleanupOutcome.Uncertain
                    if (!owner.coordinator.runColdStartCleanup().isSuccess) return@withLock failedAuth()
                    val attempt = owner.coordinator.authorizeSignInAttempt().getOrNull() ?: return@withLock failedAuth()
                    val bridge = when(val made = JniBridgeClient.createScoped(
                        ScopedBridgeConfig(ScopedService.DRIVE,context.packageName,br),
                        KeystoreBridgeStore(owner.nativeCallback))) {
                        is BridgeResult.Success -> made.value
                        else -> return@withLock failedAuth()
                    }
                    client = bridge
                    val opened = bridge.openFixtureSessionBlocking(attempt.value)
                    if (opened !is BridgeResult.Success) return@withLock failedAuth()
                    val status=opened.value.summary
                    if (status.region != br || status.generation <= 0 || owner.coordinator.currentSnapshot().activeGeneration?.value != status.generation)
                        return@withLock failedAuth()
                    currentCoroutineContext().ensureActive()
                    generation=status.generation
                    activeRegion=region
                    DriveAuthStepResult.Authenticated(region,"Synthetic native Drive",true)
                }
            }
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            withContext(Dispatchers.IO + NonCancellable) { mutex.withLock { cleanupLocked() } }
            throw cancelled
        }
    }

    private fun failedAuth(): DriveAuthStepResult {
        val ok=cleanupLocked()
        return DriveAuthStepResult.Failure(if(ok) DriveErrorCode.LoadFailed else DriveErrorCode.CleanupFailed)
    }
    private fun cleanupLocked():Boolean {
        pendingRegion=null; activeRegion=null; generation=0
        val bridge=client
        val owner=store
        val nativeOk=if(bridge==null) true else {
            // Always attempt the bounded close even after logout failure; local cleanup still
            // must be separately confirmed. Do not admit another session on uncertain close.
            bridge.logoutBlocking()
            bridge.closeBridge() is BridgeResult.Success
        }
        val localOk=owner==null || if(owner.coordinator.currentSnapshot().state == LifecycleGateState.CLEANUP_PENDING) {
            owner.coordinator.retryCleanup().isSuccess
        } else owner.coordinator.logout().isSuccess
        if(nativeOk && localOk){
            client=null;store=null;owner?.close()
            cleanup=DriveCleanupOutcome.ConfirmedClean
            return true
        }
        cleanup=DriveCleanupOutcome.Uncertain
        return false
    }

    override suspend fun retryPreviousSessionCleanup(): DriveCleanupOutcome =
        withContext(Dispatchers.IO + NonCancellable) {
            mutex.withLock {
                if (store != null || client != null) {
                    cleanupLocked()
                    cleanup
                } else clearPreviousSessionArtifacts()
            }
        }

    override suspend fun signOut() { withContext(Dispatchers.IO + NonCancellable) { mutex.withLock { cleanupLocked() } } }

    override suspend fun loadFolderPage(region: DriveRegion, folderId: DriveFolderId, cursor: DriveCursor?,
        onProgress: (Float?) -> Unit):DriveFolderLoadResult = withContext(Dispatchers.IO) {
        mutex.withLock {
            val bridge=client ?: return@withLock DriveFolderLoadResult.Disconnected
            if (activeRegion!=region || generation<=0) return@withLock DriveFolderLoadResult.Disconnected
            if(cursor!=null) return@withLock DriveFolderLoadResult.Failure(DriveErrorCode.PaginationLoopDetected)
            val nativeId=if(folderId==DriveUiState.ROOT_FOLDER_ID) ROOT_ID else folderId.value
            val result = suspendCancellableCoroutine<BridgeResult<ByteArray>> { continuation ->
                val cancellation = BridgeCancellationToken()
                continuation.invokeOnCancellation { cancellation.cancel() }
                val response = bridge.readScopedBlocking(generation,ScopedReadOperation.DriveListFolder(nativeId),cancellation)
                continuation.resume(response)
            }
            when(result){
                is BridgeResult.Success -> try {
                    val root=JSONObject(result.value.toString(Charsets.UTF_8))
                    if(root.getString("folderId")!=nativeId) return@withLock DriveFolderLoadResult.Failure(DriveErrorCode.LoadFailed)
                    val rows=root.getJSONArray("items")
                    if(rows.length()>500) return@withLock DriveFolderLoadResult.Failure(DriveErrorCode.LimitExceeded)
                    val ids=HashSet<String>()
                    val items=List(rows.length()) { i ->
                        val node=rows.getJSONObject(i)
                        val id=node.getString("id")
                        require(id!=nativeId && ids.add(id) && id.length in 1..512 && node.getString("parent")==nativeId)
                        val type=when(node.getString("kind")){
                            "file"->DriveItemKind.File
                            "folder","appLibrary"->DriveItemKind.Folder
                            "unsupported"->DriveItemKind.Unsupported
                            else->error("Invalid type")
                        }
                        DriveItem(DriveNodeId(id),folderId,type,node.getString("name"),
                            sizeBytes=if(node.isNull("size")) null else node.getLong("size"),
                            versionTag=if(node.isNull("version")) null else node.getString("version"))
                    }
                    currentCoroutineContext().ensureActive()
                    if(items.isEmpty()) DriveFolderLoadResult.Empty else DriveFolderLoadResult.Success(DrivePage(folderId,items))
                }catch(cancelled:kotlinx.coroutines.CancellationException){throw cancelled}
                catch(_: Exception){DriveFolderLoadResult.Failure(DriveErrorCode.LoadFailed)}
                else->DriveFolderLoadResult.Failure(DriveErrorCode.LoadFailed)
            }
        }
    }
    override suspend fun loadSafePreview(region: DriveRegion,item: DriveItem):DrivePreviewLoadResult =
        DrivePreviewLoadResult.Unsupported

    private companion object { const val ROOT_ID="FOLDER::com.apple.CloudDocs::root" }
}
