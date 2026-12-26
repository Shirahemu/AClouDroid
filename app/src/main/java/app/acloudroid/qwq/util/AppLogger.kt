package app.acloudroid.qwq.util

import android.content.Context
import java.io.File

/**
 * Privacy-first logger. Free-form messages and exception text may contain account data,
 * file names or signed URLs, so they are deliberately never emitted or persisted.
 */
@Suppress("UNUSED_PARAMETER")
object AppLogger {
    fun init(context: Context) {
        clearLogs(context)
        File(context.cacheDir, "map_tiles").deleteRecursively()
    }

    fun v(tag: String, message: String) = Unit
    fun d(tag: String, message: String) = Unit
    fun i(tag: String, message: String) = Unit
    fun w(tag: String, message: String, throwable: Throwable? = null) = Unit
    fun e(tag: String, message: String, throwable: Throwable? = null) = Unit

    fun clearLogs(context: Context) {
        File(context.filesDir, "logs").deleteRecursively()
        File(context.cacheDir, "logs").deleteRecursively()
        File(context.cacheDir, "app_behavior_combined.log").delete()
    }
}
