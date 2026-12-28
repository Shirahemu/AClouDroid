package app.acloudroid.suite.securestorage

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Static boundary audit for `android-suite/secure-storage` production sources.
 *
 * Verifies zero logging, zero network APIs, zero shared/external storage, and zero permissions
 * or exported components in the module manifest.
 */
class SecureStorageBoundaryAuditTest {
    @Test
    fun mainSourcesContainNoLoggingNetworkExportOrThirdPartySdks() {
        val mainDir = locateModuleFile("src/main")
        assertTrue("Expected src/main directory at $mainDir", mainDir.isDirectory)

        val kotlinFiles = mainDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        assertTrue("Expected production Kotlin files under $mainDir", kotlinFiles.isNotEmpty())

        val forbiddenMarkers = listOf(
            "android.util.Log",
            "println(",
            "printStackTrace(",
            "java.net.",
            "javax.net.",
            "okhttp",
            "retrofit",
            "http://",
            "https://",
            "SharedPreferences",
            "getExternalFilesDir",
            "MODE_WORLD_READABLE",
            "sharedUserId",
            "EncryptedSharedPreferences",
            "com.google.crypto.tink",
        )

        for (file in kotlinFiles) {
            val content = file.readText(Charsets.UTF_8)
            for (marker in forbiddenMarkers) {
                assertFalse(
                    "${file.name} must not reference forbidden marker '$marker'",
                    content.contains(marker),
                )
            }
        }
    }

    @Test
    fun manifestDeclaresZeroPermissionsAndZeroComponents() {
        val manifest = locateModuleFile("src/main/AndroidManifest.xml")
        assertTrue("Expected AndroidManifest.xml at $manifest", manifest.isFile)
        val xml = manifest.readText(Charsets.UTF_8)
        for (forbidden in listOf(
            "<uses-permission",
            "<permission",
            "<activity",
            "<service",
            "<receiver",
            "<provider",
            "android:exported=\"true\"",
            "allowBackup=\"true\"",
        )) {
            assertFalse("AndroidManifest.xml must not contain '$forbidden'", xml.contains(forbidden))
        }
    }

    private fun locateModuleFile(relativePath: String): File {
        val direct = File(relativePath)
        if (direct.exists()) return direct
        val fromSuite = File("secure-storage", relativePath)
        if (fromSuite.exists()) return fromSuite
        return File("android-suite/secure-storage", relativePath)
    }
}
