package app.acloudroid.suite.design.theme

import android.content.Context
import android.content.ContextWrapper
import android.graphics.Color as AndroidColor
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalContext

/**
 * Applies transparent edge-to-edge system bars matching [darkTheme] on a host [ComponentActivity].
 *
 * Host apps may call this directly in `onCreate` or opt into [SuiteEdgeToEdgeEffect] inside
 * their root composable. Does not force wallpaper colors or require any permissions.
 */
fun ComponentActivity.enableSuiteEdgeToEdge(darkTheme: Boolean) {
    val barStyle = if (darkTheme) {
        SystemBarStyle.dark(AndroidColor.TRANSPARENT)
    } else {
        SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
    }
    enableEdgeToEdge(
        statusBarStyle = barStyle,
        navigationBarStyle = barStyle,
    )
}

/**
 * Keeps host activity system bar icon polarity synchronized with the resolved [darkTheme].
 * Safely does nothing in previews or non-Activity contexts.
 */
@Composable
fun SuiteEdgeToEdgeEffect(darkTheme: Boolean) {
    val context = LocalContext.current
    SideEffect {
        context.findComponentActivity()?.enableSuiteEdgeToEdge(darkTheme = darkTheme)
    }
}

private tailrec fun Context.findComponentActivity(): ComponentActivity? = when (this) {
    is ComponentActivity -> this
    is ContextWrapper -> baseContext.findComponentActivity()
    else -> null
}
