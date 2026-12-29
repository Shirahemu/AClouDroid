package app.acloudroid.suite.drive.data

import app.acloudroid.suite.drive.storage.DriveSandboxCache

/**
 * `offlineDebug`-only backend factory providing deterministic local synthetic fixtures.
 * Never compiled into `offlineRelease`, `liveDebug`, or `liveRelease`.
 */
object PlatformDriveBackendFactory {
    const val isSyntheticFixtureBuild: Boolean = true

    fun create(cache: DriveSandboxCache): DriveBackendGateway = SyntheticDebugDriveBackend(cache)
}
