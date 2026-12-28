package app.acloudroid.suite.photos

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.lifecycle.lifecycleScope
import app.acloudroid.suite.photos.data.PlatformPhotosBackendFactory
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import app.acloudroid.suite.photos.ui.PhotosAppRoot
import java.io.File

class MainActivity : ComponentActivity() {
    private lateinit var sandboxCache: PhotosSandboxCache
    private lateinit var controller: PhotosAppController

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        sandboxCache = PhotosSandboxCache(
            cacheRootDir = File(cacheDir, PhotosSandboxCache.CACHE_SUBDIR_NAME),
        )
        val backend = PlatformPhotosBackendFactory.create(sandboxCache)
        controller = PhotosAppController(
            scope = lifecycleScope,
            backend = backend,
            cache = sandboxCache,
        )

        setContent {
            PhotosAppRoot(
                controller = controller,
                cache = sandboxCache,
                applyEdgeToEdge = true,
            )
        }
    }
}
