package app.acloudroid.suite.jnibridge

/**
 * Low-level transport abstraction over the Rust `icloud_jni` `cdylib`.
 *
 * Production callers use [JniNativeTransport]; JVM unit tests inject a synthetic fake
 * isolated under `src/test`.
 */
interface NativeBridgeTransport {
    fun handshake(requestJson: ByteArray): ByteArray
    fun createBridge(requestJson: ByteArray, storeCallback: SessionStoreNativeCallback): ByteArray
    fun scopedRead(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = error("Scoped ABI unavailable")
    fun beginFixture(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = error("Fixture ABI unavailable")
    fun verifyFixture(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray = error("Fixture ABI unavailable")
    fun closeBridge(ownerId: Long): ByteArray
    fun cancelOperation(ownerId: Long, opId: Long): ByteArray
    fun getStatus(ownerId: Long): ByteArray
    fun cancelSignIn(ownerId: Long): ByteArray
    fun retryCleanup(ownerId: Long): ByteArray
    fun beginSignIn(
        ownerId: Long,
        opId: Long,
        requestJson: ByteArray,
        appleIdUtf8: ByteArray,
        passwordUtf8: ByteArray,
    ): ByteArray

    fun requestSmsCode(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun verifySecondFactor(
        ownerId: Long,
        opId: Long,
        requestJson: ByteArray,
        codeUtf8: ByteArray,
    ): ByteArray

    fun refreshSession(ownerId: Long, opId: Long): ByteArray
    fun logout(ownerId: Long, opId: Long): ByteArray
    fun checkPrimaryZone(ownerId: Long, opId: Long): ByteArray
    fun fetchLibraryPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun fetchChanges(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun refreshAssetUrls(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun fetchRecentlyDeletedPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun fetchRecentlyDeletedIds(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun fetchAlbums(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun fetchAlbumAssets(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun fetchSmartAlbumPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun fetchCounts(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
    fun downloadMedia(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray
}

/**
 * Production JNI binding to `libicloud_jni.so`.
 *
 * Exact JNI method names and signatures are preserved by `consumer-rules.pro` and match
 * `rust-core/crates/icloud-jni/src/jni_abi.rs`.
 */
class JniNativeTransport : NativeBridgeTransport {
    init {
        ensureLibraryLoaded()
    }

    override fun handshake(requestJson: ByteArray): ByteArray = nativeHandshake(requestJson)

    override fun createBridge(
        requestJson: ByteArray,
        storeCallback: SessionStoreNativeCallback,
    ): ByteArray = nativeCreateBridge(requestJson, storeCallback)

    override fun scopedRead(ownerId: Long, opId: Long, requestJson: ByteArray) = nativeScopedRead(ownerId,opId,requestJson)
    override fun beginFixture(ownerId: Long, opId: Long, requestJson: ByteArray) = nativeBeginFixture(ownerId,opId,requestJson)
    override fun verifyFixture(ownerId: Long, opId: Long, requestJson: ByteArray) = nativeVerifyFixture(ownerId,opId,requestJson)

    override fun closeBridge(ownerId: Long): ByteArray = nativeCloseBridge(ownerId)

    override fun cancelOperation(ownerId: Long, opId: Long): ByteArray =
        nativeCancelOperation(ownerId, opId)

    override fun getStatus(ownerId: Long): ByteArray = nativeGetStatus(ownerId)

    override fun cancelSignIn(ownerId: Long): ByteArray = nativeCancelSignIn(ownerId)

    override fun retryCleanup(ownerId: Long): ByteArray = nativeRetryCleanup(ownerId)

    override fun beginSignIn(
        ownerId: Long,
        opId: Long,
        requestJson: ByteArray,
        appleIdUtf8: ByteArray,
        passwordUtf8: ByteArray,
    ): ByteArray = nativeBeginSignIn(ownerId, opId, requestJson, appleIdUtf8, passwordUtf8)

    override fun requestSmsCode(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
        nativeRequestSmsCode(ownerId, opId, requestJson)

    override fun verifySecondFactor(
        ownerId: Long,
        opId: Long,
        requestJson: ByteArray,
        codeUtf8: ByteArray,
    ): ByteArray = nativeVerifySecondFactor(ownerId, opId, requestJson, codeUtf8)

    override fun refreshSession(ownerId: Long, opId: Long): ByteArray =
        nativeRefreshSession(ownerId, opId)

    override fun logout(ownerId: Long, opId: Long): ByteArray = nativeLogout(ownerId, opId)

    override fun checkPrimaryZone(ownerId: Long, opId: Long): ByteArray =
        nativeCheckPrimaryZone(ownerId, opId)

    override fun fetchLibraryPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
        nativeFetchLibraryPage(ownerId, opId, requestJson)

    override fun fetchChanges(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
        nativeFetchChanges(ownerId, opId, requestJson)

    override fun refreshAssetUrls(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
        nativeRefreshAssetUrls(ownerId, opId, requestJson)

    override fun fetchRecentlyDeletedPage(
        ownerId: Long,
        opId: Long,
        requestJson: ByteArray,
    ): ByteArray = nativeFetchRecentlyDeletedPage(ownerId, opId, requestJson)

    override fun fetchRecentlyDeletedIds(
        ownerId: Long,
        opId: Long,
        requestJson: ByteArray,
    ): ByteArray = nativeFetchRecentlyDeletedIds(ownerId, opId, requestJson)

    override fun fetchAlbums(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
        nativeFetchAlbums(ownerId, opId, requestJson)

    override fun fetchAlbumAssets(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
        nativeFetchAlbumAssets(ownerId, opId, requestJson)

    override fun fetchSmartAlbumPage(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
        nativeFetchSmartAlbumPage(ownerId, opId, requestJson)

    override fun fetchCounts(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
        nativeFetchCounts(ownerId, opId, requestJson)

    override fun downloadMedia(ownerId: Long, opId: Long, requestJson: ByteArray): ByteArray =
        nativeDownloadMedia(ownerId, opId, requestJson)

    companion object {
        private const val NATIVE_LIB_NAME: String = "icloud_jni"

        @Volatile
        private var loaded: Boolean = false

        private fun ensureLibraryLoaded() {
            if (!loaded) {
                synchronized(this) {
                    if (!loaded) {
                        System.loadLibrary(NATIVE_LIB_NAME)
                        loaded = true
                    }
                }
            }
        }

        @JvmStatic
        external fun nativeHandshake(requestJson: ByteArray): ByteArray

        @JvmStatic
        external fun nativeCreateBridge(
            requestJson: ByteArray,
            storeCallback: SessionStoreNativeCallback,
        ): ByteArray

        @JvmStatic
        external fun nativeCloseBridge(ownerId: Long): ByteArray

        @JvmStatic
        external fun nativeCancelOperation(ownerId: Long, opId: Long): ByteArray

        @JvmStatic
        external fun nativeGetStatus(ownerId: Long): ByteArray

        @JvmStatic
        external fun nativeCancelSignIn(ownerId: Long): ByteArray

        @JvmStatic
        external fun nativeRetryCleanup(ownerId: Long): ByteArray

        @JvmStatic
        external fun nativeBeginSignIn(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
            appleIdUtf8: ByteArray,
            passwordUtf8: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeRequestSmsCode(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeVerifySecondFactor(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
            codeUtf8: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeRefreshSession(ownerId: Long, opId: Long): ByteArray

        @JvmStatic
        external fun nativeLogout(ownerId: Long, opId: Long): ByteArray

        @JvmStatic
        external fun nativeCheckPrimaryZone(ownerId: Long, opId: Long): ByteArray

        @JvmStatic
        external fun nativeFetchLibraryPage(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeFetchChanges(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeRefreshAssetUrls(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeFetchRecentlyDeletedPage(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeFetchRecentlyDeletedIds(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeFetchAlbums(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeFetchAlbumAssets(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeFetchSmartAlbumPage(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic
        external fun nativeFetchCounts(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray

        @JvmStatic external fun nativeScopedRead(ownerId:Long,opId:Long,requestJson:ByteArray):ByteArray
        @JvmStatic external fun nativeBeginFixture(ownerId:Long,opId:Long,requestJson:ByteArray):ByteArray
        @JvmStatic external fun nativeVerifyFixture(ownerId:Long,opId:Long,requestJson:ByteArray):ByteArray

        @JvmStatic
        external fun nativeDownloadMedia(
            ownerId: Long,
            opId: Long,
            requestJson: ByteArray,
        ): ByteArray
    }
}
