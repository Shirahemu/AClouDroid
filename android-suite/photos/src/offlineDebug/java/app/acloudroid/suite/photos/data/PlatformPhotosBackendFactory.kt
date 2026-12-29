package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.storage.PhotosSandboxCache

/**
 * `offlineDebug`-only backend factory that provides deterministic local synthetic fixtures.
 * Never compiled into `offlineRelease`, `liveDebug`, or `liveRelease` builds.
 */
object PlatformPhotosBackendFactory {
    internal val previewExample: Triple<String, String, String>? = Triple("syn-demo", "local-preview", SyntheticDebugPhotosBackend.SYNTHETIC_TWO_FACTOR_CODE)

    fun create(context: android.content.Context,cache: PhotosSandboxCache): PhotosBackendGateway = NativePreviewPhotosBackend(context)

    fun create(cache: PhotosSandboxCache): PhotosBackendGateway = SyntheticDebugPhotosBackend(cache)
}
