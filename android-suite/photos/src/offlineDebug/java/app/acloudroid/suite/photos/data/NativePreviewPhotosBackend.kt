package app.acloudroid.suite.photos.data

import android.content.Context
import app.acloudroid.suite.jnibridge.*
import app.acloudroid.suite.photos.model.*
import app.acloudroid.suite.securestorage.SessionRegion
import app.acloudroid.suite.securestorage.integration.*
import java.time.Instant
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.atomic.AtomicLong
import org.json.JSONObject

/** Genuine shared native fixture runtime. No network route or real credentials. Media is metadata-only
 * until Rust and Android storage prove common staging/permit, so viewer never claims an original. */
internal class NativePreviewPhotosBackend(private val context:Context): PhotosBackendGateway {
    override val isSignInSupported=true
    override val isDebugFixtureBackend=true
    private var storage: ScopedSecureStorage?=null
    private val bridge=AtomicReference<JniBridgeClient?>()
    private val pending=AtomicReference<PhotosAuthAttemptHandle?>()
    private val nonce=AtomicLong(1)
    @Volatile private var disposed=false
    @Volatile private var scenario=PhotosDebugScenario.Normal
    override fun setDebugScenario(scenario: PhotosDebugScenario){this.scenario=scenario}

    @Synchronized private fun obtainStorage(): ScopedSecureStorage? {
        if(disposed)return null
        storage?.let{return it}
        return when(val r=ScopedSecureStorage.create(context,SecureService.PHOTOS,SessionRegion.GLOBAL)){
            is IntegrationResult.Success -> r.value.also {storage=it}
            is IntegrationResult.Failure -> null
        }
    }
    override fun inspectStartupStorageState()=PhotosStartupStorageState.RequiresCleanup
    override fun clearPreviousSessionArtifacts():PhotosCleanupOutcome{
        val s=obtainStorage()?:return PhotosCleanupOutcome.Uncertain
        return if(s.coordinator.runColdStartCleanup() is IntegrationResult.Success) PhotosCleanupOutcome.ConfirmedClean
        else PhotosCleanupOutcome.Uncertain
    }
    override suspend fun beginSignIn(region:PhotosRegion,accountIdentifier:String,password:String):PhotosAuthStepResult{
        if(disposed || region!=PhotosRegion.Global || scenario==PhotosDebugScenario.Offline)return PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)
        val a=PhotosAuthAttemptHandle("local-preview",nonce.getAndIncrement().toString(),0)
        pending.set(a)
        return PhotosAuthStepResult.TwoFactorChallenge(region,a)
    }
    override suspend fun submitTwoFactorCode(region:PhotosRegion,attemptHandle:PhotosAuthAttemptHandle,code:String):PhotosAuthStepResult{
        if(!pending.compareAndSet(attemptHandle,null) || region!=PhotosRegion.Global)return PhotosAuthStepResult.Failure(PhotosErrorCode.StaleAuthAttempt)
        val expected=attemptHandle.attemptId.toLongOrNull()?.plus(1)?:return PhotosAuthStepResult.Failure(PhotosErrorCode.StaleAuthAttempt)
        if(disposed || nonce.get()!=expected)return PhotosAuthStepResult.Failure(PhotosErrorCode.Cancelled)
        val s=obtainStorage()?:return PhotosAuthStepResult.CommitUncertain
        val attempt=(s.coordinator.authorizeSignInAttempt() as? IntegrationResult.Success)?.value ?:return PhotosAuthStepResult.CommitUncertain
        if(disposed || nonce.get()!=expected){s.coordinator.cancelSignInAttempt(attempt);return PhotosAuthStepResult.Failure(PhotosErrorCode.Cancelled)}
        val c=(JniBridgeClient.createScoped(ScopedBridgeConfig(ScopedService.PHOTOS,context.packageName,BridgeRegion.GLOBAL),KeystoreBridgeStore(s.nativeCallback)) as? BridgeResult.Success)?.value
            ?:run {s.coordinator.cancelSignInAttempt(attempt);return PhotosAuthStepResult.Failure(PhotosErrorCode.BackendUnavailable)}
        if(!bridge.compareAndSet(null,c)){c.closeBridge();s.coordinator.cancelSignInAttempt(attempt);return PhotosAuthStepResult.CommitUncertain}
        if(disposed || nonce.get()!=expected){
            s.coordinator.cancelSignInAttempt(attempt)
            if(c.closeBridge() is BridgeResult.Success) bridge.compareAndSet(c,null)
            return PhotosAuthStepResult.Failure(PhotosErrorCode.Cancelled)
        }
        return when(val result=c.openFixtureSessionBlocking(attempt.value)){
            is BridgeResult.Success ->
                if(disposed || nonce.get()!=expected) PhotosAuthStepResult.CommittedAfterCancel(region,result.value.ownerId.toString(),result.value.summary.generation,null,true)
                else PhotosAuthStepResult.Authenticated(region,result.value.ownerId.toString(),result.value.summary.generation,null,true)
            is BridgeResult.CommittedAfterCancel -> PhotosAuthStepResult.CommittedAfterCancel(region,result.value.ownerId.toString(),result.value.summary.generation,null,true)
            is BridgeResult.Failure -> {
                s.coordinator.cancelSignInAttempt(attempt)
                if(c.closeBridge() is BridgeResult.Success) bridge.compareAndSet(c,null)
                // Uncertain store/close never becomes a fake signed-out success.
                if(result.error.code in setOf(BridgeErrorCode.CLEANUP_PENDING,BridgeErrorCode.STORAGE_COMMIT_UNCERTAIN) || bridge.get()!=null)
                    PhotosAuthStepResult.CommitUncertain else PhotosAuthStepResult.Failure(PhotosErrorCode.LoadFailed)
            }
        }
    }
    override suspend fun cancelSignIn(attemptHandle:PhotosAuthAttemptHandle?){
        nonce.incrementAndGet()
        pending.set(null)
        storage?.coordinator?.cancelSignInAttempt()
        bridge.get()?.cancelSignIn()
    }
    override suspend fun signOut(expectedOwnerId:String?,expectedGeneration:Long?){
        nonce.incrementAndGet()
        pending.set(null)
        val c=bridge.get()
        if(c!=null){
            if(expectedOwnerId!=null && c.ownerHandle.ownerId.toString()!=expectedOwnerId)return
            if(c.logoutBlocking() is BridgeResult.Failure || c.closeBridge() !is BridgeResult.Success)error("Uncertain owner cleanup")
            bridge.compareAndSet(c,null)
        }
        val s=storage
        if(s!=null && s.coordinator.logout() !is IntegrationResult.Success)error("Uncertain storage cleanup")
    }
    override fun dispose(){
        disposed=true
        nonce.incrementAndGet()
        pending.set(null)
        val c=bridge.get()
        if(c!=null){
            c.cancelSignIn()
            if(c.logoutBlocking() is BridgeResult.Failure || c.closeBridge() !is BridgeResult.Success)return
            bridge.compareAndSet(c,null)
        }
        synchronized(this){
            storage?.coordinator?.logout()
            storage?.close()
            storage=null
        }
    }

    override suspend fun loadLibrary(region:PhotosRegion,expectedOwnerId:String,expectedGeneration:Long,onProgress:(Float?)->Unit):PhotosLibraryLoadResult{
        if(scenario==PhotosDebugScenario.Error)return PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
        if(scenario==PhotosDebugScenario.Empty)return PhotosLibraryLoadResult.Empty
        if(scenario==PhotosDebugScenario.Offline)return PhotosLibraryLoadResult.Offline(expectedOwnerId,expectedGeneration,null)
        val c=bridge.get()?:return PhotosLibraryLoadResult.Disconnected
        if(c.ownerHandle.ownerId.toString()!=expectedOwnerId)return PhotosLibraryLoadResult.StaleGeneration
        fun read(op:ScopedReadOperation):JSONObject?{
            val response=c.readScopedBlocking(expectedGeneration,op) as? BridgeResult.Success ?:return null
            return JSONObject(response.value.toString(Charsets.UTF_8))
        }
        return try{
            if(read(ScopedReadOperation.PhotosPrimaryZone)==null)return PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
            val page=read(ScopedReadOperation.PhotosLibraryPage())?:return PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
            val items=mutableListOf<PhotosMediaItem>()
            fun append(obj:JSONObject) {
                val photos=obj.getJSONArray("photos")
                require(photos.length()<=100)
                for(i in 0 until photos.length()){
                    val p=photos.getJSONObject(i)
                    if(p.optBoolean("isDeleted") || p.optBoolean("isHidden"))continue
                    val id=p.getString("id")
                    if(items.any{it.id==id})continue
                    val name=p.getString("filename")
                    val master=p.optJSONObject("master")
                    val width=master?.optInt("width",0)?:0
                    val height=master?.optInt("height",0)?:0
                    val captured=if(p.has("assetDateMs")) Instant.ofEpochMilli(p.getLong("assetDateMs")).toString() else ""
                    val video=p.optString("mediaType")=="VIDEO"
                    items.add(PhotosMediaItem(id,name,name,"native-fixture","Sample metadata",captured,
                        if(video) PhotosMediaType.Video else PhotosMediaType.Photo,if(video)"video/unknown" else "image/unknown",
                        width,height,aspectRatio=if(width>0 && height>0) (width.toFloat()/height).coerceIn(.1f,10f) else 1f,
                        cacheKey="native-unavailable-${items.size}",isCachedLocally=false))
                }
            }
            append(page)
            var current=page
            val visited=mutableSetOf<String>()
            while(current.optBoolean("hasMore")){
                val marker=current.optString("continuationMarker")
                require(marker.isNotEmpty() && visited.size<16 && visited.add(marker))
                current=read(ScopedReadOperation.PhotosLibraryPage(marker))
                    ?:return PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
                append(current)
            }
            val albums=mutableListOf<PhotosAlbum>()
            val listed=read(ScopedReadOperation.PhotosAlbums)?.getJSONArray("albums")?:return PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)
            require(listed.length()<=100)
            for(i in 0 until listed.length()){
                val album=listed.getJSONObject(i)
                val id=album.getString("id")
                // Fixture membership supported only for the verified fixture album. No invented memberships.
                val contents=read(ScopedReadOperation.PhotosAlbumAssets(id))
                if(contents!=null) {
                    append(contents)
                    val photos=contents.getJSONArray("photos")
                    albums.add(PhotosAlbum(id,album.getString("name"),List(photos.length()){photos.getJSONObject(it).getString("id")}))
                } else albums.add(PhotosAlbum(id,album.getString("name"),emptyList()))
            }
            if(bridge.get()!==c) PhotosLibraryLoadResult.StaleGeneration
            else PhotosLibraryLoadResult.Success(expectedOwnerId,expectedGeneration,PhotosLibrarySnapshot(items,albums))
        }catch(_:Throwable){PhotosLibraryLoadResult.Failure(PhotosErrorCode.LoadFailed)}
    }
}
