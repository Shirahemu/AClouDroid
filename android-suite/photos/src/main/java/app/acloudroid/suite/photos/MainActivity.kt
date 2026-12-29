package app.acloudroid.suite.photos

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.annotation.VisibleForTesting
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.lifecycleScope
import app.acloudroid.suite.design.components.SuiteWindowSize
import app.acloudroid.suite.photos.data.PlatformPhotosBackendFactory
import app.acloudroid.suite.photos.state.PhotosAppController
import app.acloudroid.suite.photos.storage.PhotosSandboxCache
import app.acloudroid.suite.photos.ui.PhotosAppRoot
import java.io.File
import kotlinx.coroutines.Dispatchers

class MainActivity : ComponentActivity() {
    private lateinit var sandboxCache: PhotosSandboxCache
    private lateinit var controller: PhotosAppController

    private var activeHarness by mutableStateOf<PhotosActivityHarness?>(null)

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
            ioDispatcher = Dispatchers.IO,
        )
        activeHarness = PhotosActivityHarness(
            controller = controller,
            cache = sandboxCache,
            windowSizeOverride = null,
            applyEdgeToEdge = true,
        )

        setContent {
            val harness = activeHarness ?: return@setContent
            PhotosAppRoot(
                controller = harness.controller,
                cache = harness.cache,
                windowSizeOverride = harness.windowSizeOverride,
                applyEdgeToEdge = harness.applyEdgeToEdge,
            )
        }
    }

    @VisibleForTesting
    internal fun installTestHarness(
        controller: PhotosAppController,
        cache: PhotosSandboxCache,
        windowSizeOverride: SuiteWindowSize? = null,
        applyEdgeToEdge: Boolean = false,
    ) {
        activeHarness = PhotosActivityHarness(
            controller = controller,
            cache = cache,
            windowSizeOverride = windowSizeOverride,
            applyEdgeToEdge = applyEdgeToEdge,
        )
    }

    private data class PhotosActivityHarness(
        val controller: PhotosAppController,
        val cache: PhotosSandboxCache,
        val windowSizeOverride: SuiteWindowSize?,
        val applyEdgeToEdge: Boolean,
    )
}
