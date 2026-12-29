package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.storage.PhotosSandboxCache

/**
 * `live` flavor backend factory (`liveDebug` and `liveRelease`).
 *
 * Declares `INTERNET` exclusively in `src/live/AndroidManifest.xml` for direct Apple transport,
 * but remains fail-closed behind [DisconnectedReleasePhotosBackendFactory] (unwired ports) until
 * the JNI bridge and Secure Storage contracts are finalized and pass the integration gate.
 * Performs zero live Apple requests and contains zero synthetic fixtures.
 */
object PlatformPhotosBackendFactory {
    internal val previewExample: Triple<String, String, String>? = null

    fun create(context: android.content.Context,cache: PhotosSandboxCache): PhotosBackendGateway = create(cache)

    fun create(cache: PhotosSandboxCache): PhotosBackendGateway =
        DisconnectedReleasePhotosBackendFactory.create()
}
