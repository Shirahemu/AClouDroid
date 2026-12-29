package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.storage.PhotosSandboxCache

/**
 * `offlineRelease` backend factory.
 *
 * Always binds the strictly disconnected shell backend (no `INTERNET` permission, zero synthetic
 * fixtures, forbids fake login) until the integration gate passes.
 */
object PlatformPhotosBackendFactory {
    internal val previewExample: Triple<String, String, String>? = null

    fun create(cache: PhotosSandboxCache): PhotosBackendGateway =
        DisconnectedReleasePhotosBackendFactory.create()
}
