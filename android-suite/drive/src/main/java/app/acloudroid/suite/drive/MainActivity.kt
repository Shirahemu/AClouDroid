package app.acloudroid.suite.drive

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.lifecycle.lifecycleScope
import app.acloudroid.suite.drive.data.PlatformDriveBackendFactory
import app.acloudroid.suite.drive.state.DriveAppController
import app.acloudroid.suite.drive.storage.DriveSandboxCache
import app.acloudroid.suite.drive.ui.DriveAppRoot
import java.io.File

class MainActivity : ComponentActivity() {
    private lateinit var sandboxCache: DriveSandboxCache
    private lateinit var controller: DriveAppController

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        sandboxCache = DriveSandboxCache(
            cacheRootDir = File(cacheDir, DriveSandboxCache.CACHE_SUBDIR_NAME),
            allowSyntheticWrites = PlatformDriveBackendFactory.isSyntheticFixtureBuild,
        )
        val backend = PlatformDriveBackendFactory.create(sandboxCache)
        controller = DriveAppController(
            scope = lifecycleScope,
            backend = backend,
            cache = sandboxCache,
        )

        setContent {
            DriveAppRoot(
                controller = controller,
                cache = sandboxCache,
                applyEdgeToEdge = true,
            )
        }
    }
}
