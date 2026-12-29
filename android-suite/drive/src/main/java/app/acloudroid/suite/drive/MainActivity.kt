package app.acloudroid.suite.drive

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.lifecycle.lifecycleScope
import app.acloudroid.suite.drive.data.PlatformDriveBackendFactory
import app.acloudroid.suite.drive.data.DriveBackendGateway
import app.acloudroid.suite.drive.model.DriveSessionState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.cancel
import app.acloudroid.suite.drive.state.DriveAppController
import app.acloudroid.suite.drive.storage.DriveSandboxCache
import app.acloudroid.suite.drive.ui.DriveAppRoot
import java.io.File

class MainActivity : ComponentActivity() {
    private lateinit var sandboxCache: DriveSandboxCache
    private lateinit var controller: DriveAppController
    private lateinit var backend: DriveBackendGateway

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        sandboxCache = DriveSandboxCache(
            cacheRootDir = File(cacheDir, DriveSandboxCache.CACHE_SUBDIR_NAME),
            allowSyntheticWrites = PlatformDriveBackendFactory.isSyntheticFixtureBuild,
        )
        backend = PlatformDriveBackendFactory.create(sandboxCache, this)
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

    override fun onStop() {
        if (::controller.isInitialized && controller.uiState.value.session !is DriveSessionState.Disconnected &&
            controller.uiState.value.session !is DriveSessionState.CleanupPending) controller.confirmLogout()
        super.onStop()
    }

    override fun onDestroy() {
        // Activity lifecycleScope is cancelled by destruction; explicit bounded backend
        // cleanup owns terminal result in its own worker, never re-publishes UI.
        if (::backend.isInitialized) {
            val cleanupScope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
            cleanupScope.launch { try { backend.signOut() } finally { cleanupScope.cancel() } }
        }
        super.onDestroy()
    }
}
