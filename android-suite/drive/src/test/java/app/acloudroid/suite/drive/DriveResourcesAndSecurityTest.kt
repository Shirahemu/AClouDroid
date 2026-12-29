package app.acloudroid.suite.drive

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DriveResourcesAndSecurityTest {

    private fun resolveDriveDir(): File {
        val candidates = listOf(
            File("."),
            File("drive"),
            File("android-suite/drive"),
        )
        return candidates.firstOrNull { File(it, "src/main/res/values/strings.xml").isFile }
            ?: error("Could not locate drive module root from ${File(".").absolutePath}")
    }

    @Test
    fun englishDefaultStringsAndPluralsAreCompletePrefixedAndClean() {
        val stringsFile = File(resolveDriveDir(), "src/main/res/values/strings.xml")
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(stringsFile)
        val cjkRegex = Regex("[\\u4E00-\\u9FFF\\u3040-\\u30FF]")

        val stringNodes = doc.getElementsByTagName("string")
        assertTrue("Expected comprehensive English string table", stringNodes.length >= 60)
        val stringKeys = mutableSetOf<String>()
        for (i in 0 until stringNodes.length) {
            val element = stringNodes.item(i)
            val name = element.attributes.getNamedItem("name")?.nodeValue.orEmpty()
            val value = element.textContent.orEmpty().trim()
            assertTrue("String key '$name' must use drive_ prefix", name.startsWith("drive_"))
            assertTrue("Duplicate string key '$name'", stringKeys.add(name))
            assertTrue("String '$name' must not be empty", value.isNotEmpty())
            assertFalse("English default '$name' must not contain CJK: $value", cjkRegex.containsMatchIn(value))
            assertFalse(
                "String '$name' must not expose raw exception names: $value",
                value.contains("Exception") || value.contains("StackTrace"),
            )
        }

        val pluralNodes = doc.getElementsByTagName("plurals")
        assertTrue("Expected plural resources", pluralNodes.length >= 3)
        val pluralKeys = mutableSetOf<String>()
        for (i in 0 until pluralNodes.length) {
            val element = pluralNodes.item(i)
            val name = element.attributes.getNamedItem("name")?.nodeValue.orEmpty()
            assertTrue("Plurals key '$name' must use drive_ prefix", name.startsWith("drive_"))
            assertTrue("Duplicate plurals key '$name'", pluralKeys.add(name))
            val text = element.textContent.orEmpty().trim()
            assertTrue("Plurals '$name' must not be empty", text.isNotEmpty())
            assertFalse("Plurals '$name' must not contain CJK", cjkRegex.containsMatchIn(text))
        }
    }

    @Test
    fun mainProductionSourcesHaveNoHardcodedUiLiteralsNetworkSafWebViewOrSecretPersistence() {
        val mainSrc = File(resolveDriveDir(), "src/main/java")
        val productionFiles = mainSrc.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .toList()
        assertTrue("Expected production Kotlin files", productionFiles.isNotEmpty())

        val hardcodedTextRegex = Regex("""\bText\s*\(\s*(?:text\s*=\s*)?"""")
        val hardcodedCdRegex = Regex("""\bcontentDescription\s*=\s*"""")
        val cjkRegex = Regex("[\\u4E00-\\u9FFF\\u3040-\\u30FF]")
        val emailRegex = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
        val forbiddenTokens = listOf(
            "http://",
            "https://",
            "OkHttp",
            "coil",
            "Glide",
            "Firebase",
            "Analytics",
            "WebView",
            "CreateDocument",
            "OpenDocument",
            "DocumentsProvider",
            "FileProvider",
            "ACTION_VIEW",
            "ACTION_SEND",
        )

        productionFiles.forEach { file ->
            val content = file.readText(Charsets.UTF_8)
            assertFalse("Hardcoded Text literal in ${file.name}", hardcodedTextRegex.containsMatchIn(content))
            assertFalse("Hardcoded contentDescription in ${file.name}", hardcodedCdRegex.containsMatchIn(content))
            assertFalse("Hardcoded CJK in ${file.name}", cjkRegex.containsMatchIn(content))
            assertFalse("Email literal in ${file.name}", emailRegex.containsMatchIn(content))
            forbiddenTokens.forEach { token ->
                assertFalse("Forbidden token '$token' in ${file.name}", content.contains(token))
            }
        }

        val accountScreen = File(mainSrc, "app/acloudroid/suite/drive/ui/DriveAccountScreen.kt")
            .readText(Charsets.UTF_8)
        assertFalse("DriveAccountScreen must not persist secrets via rememberSaveable", accountScreen.contains("rememberSaveable"))
        assertTrue("DriveAccountScreen must call SecureWindowEffect", accountScreen.contains("SecureWindowEffect"))

        val detailScreen = File(mainSrc, "app/acloudroid/suite/drive/ui/DriveItemDetailScreen.kt")
            .readText(Charsets.UTF_8)
        assertTrue("DriveItemDetailScreen must call SecureWindowEffect", detailScreen.contains("SecureWindowEffect"))

        val windowSecurity = File(mainSrc, "app/acloudroid/suite/drive/ui/DriveWindowSecurity.kt")
            .readText(Charsets.UTF_8)
        assertTrue("DriveWindowSecurity must apply FLAG_SECURE", windowSecurity.contains("FLAG_SECURE"))

        val sandboxCache = File(mainSrc, "app/acloudroid/suite/drive/storage/DriveSandboxCache.kt")
            .readText(Charsets.UTF_8)
        assertFalse("DriveSandboxCache must not swallow fd.sync errors", sandboxCache.contains("runCatching { fos.fd.sync() }"))
        assertTrue("DriveSandboxCache must enforce allowSyntheticWrites guard", sandboxCache.contains("check(allowSyntheticWrites)"))
    }

    @Test
    fun manifestAndBackupRulesEnforceLeastPrivilegeAndNoBackup() {
        val driveDir = resolveDriveDir()
        val manifestFile = File(driveDir, "src/main/AndroidManifest.xml")
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        val doc = factory.newDocumentBuilder().parse(manifestFile)
        val androidNs = "http://schemas.android.com/apk/res/android"

        val root = doc.documentElement
        assertEquals("", root.getAttributeNS(androidNs, "sharedUserId"))

        listOf("uses-permission", "uses-permission-sdk-23", "permission").forEach { tag ->
            assertEquals("Expected zero <$tag> entries", 0, doc.getElementsByTagName(tag).length)
        }

        val appNodes = doc.getElementsByTagName("application")
        assertEquals(1, appNodes.length)
        val appElement = appNodes.item(0) as org.w3c.dom.Element
        assertEquals("false", appElement.getAttributeNS(androidNs, "allowBackup"))
        assertEquals("false", appElement.getAttributeNS(androidNs, "usesCleartextTraffic"))
        assertEquals("true", appElement.getAttributeNS(androidNs, "supportsRtl"))

        val activities = doc.getElementsByTagName("activity")
        assertEquals(1, activities.length)
        val mainActivity = activities.item(0) as org.w3c.dom.Element
        assertEquals(".MainActivity", mainActivity.getAttributeNS(androidNs, "name"))
        assertEquals("true", mainActivity.getAttributeNS(androidNs, "exported"))

        listOf("service", "receiver", "provider").forEach { tag ->
            assertEquals("Expected zero <$tag> components", 0, doc.getElementsByTagName(tag).length)
        }

        val backupRules = File(driveDir, "src/main/res/xml/drive_backup_rules.xml").readText(Charsets.UTF_8)
        val dataExtraction = File(driveDir, "src/main/res/xml/drive_data_extraction_rules.xml").readText(Charsets.UTF_8)
        listOf("root", "file", "database", "sharedpref", "external").forEach { domain ->
            assertTrue("backup rules must exclude $domain", backupRules.contains("domain=\"$domain\""))
            assertTrue("data extraction rules must exclude $domain", dataExtraction.contains("domain=\"$domain\""))
        }
        assertTrue(dataExtraction.contains("<device-transfer>"))
    }

    @Test
    fun offlineReleaseAndLiveSourceSetsHaveZeroSyntheticFixturesAndDisableSignIn() {
        val driveDir = resolveDriveDir()
        listOf("src/offlineRelease/java", "src/live/java").forEach { relativePath ->
            val srcDir = File(driveDir, relativePath)
            val files = srcDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
            assertEquals("Expected single backend factory in $relativePath", 1, files.size)
            val content = files.single().readText(Charsets.UTF_8)
            assertTrue(content.contains("isSyntheticFixtureBuild: Boolean = false"))
            assertTrue(content.contains("isDebugFixtureBackend: Boolean = false"))
            assertTrue(content.contains("isSignInSupported: Boolean = false"))
            assertTrue(content.contains("DriveErrorCode.BackendUnavailable"))
            assertTrue(content.contains("DriveFolderLoadResult.Disconnected"))
            assertFalse(content.contains("SyntheticDebugDriveBackend"))
            assertFalse(content.contains("syn-drive-"))
            assertFalse(content.contains("123456"))
        }
    }
}
