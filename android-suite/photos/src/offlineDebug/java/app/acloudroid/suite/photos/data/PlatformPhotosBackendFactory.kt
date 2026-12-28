package app.acloudroid.suite.photos.data

import app.acloudroid.suite.photos.storage.PhotosSandboxCache

/**
 * `offlineDebug`-only backend factory that provides deterministic local synthetic fixtures.
 * Never compiled into `offlineRelease`, `liveDebug`, or `liveRelease` builds.
 */
object PlatformPhotosBackendFactory {
    fun create(cache: PhotosSandboxCache): PhotosBackendGateway = SyntheticDebugPhotosBackend(cache)
}
