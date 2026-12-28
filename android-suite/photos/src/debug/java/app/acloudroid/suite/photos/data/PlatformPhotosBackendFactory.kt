package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.storage.PhotosSandboxCache

/**
 * Debug-only backend factory that provides deterministic local synthetic fixtures.
 * Never compiled into release builds.
 */
object PlatformPhotosBackendFactory {
    fun create(cache: PhotosSandboxCache): PhotosBackendGateway = SyntheticDebugPhotosBackend(cache)
}
