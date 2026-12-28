package app.acloudroid.suite.photos

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PhotosResourcesAndSecurityTest {

    private fun resolvePhotosDir(): File {
        val candidates = listOf(
            File("."),
            File("photos"),
            File("android-suite/photos"),
        )
        return candidates.firstOrNull { File(it, "src/main/res/values/strings.xml").isFile }
            ?: error("Could not locate photos module root from ${File(".").absolutePath}")
    }

    @Test
    fun englishDefaultStringsAndPluralsAreCompletePrefixedAndClean() {
        val stringsFile = File(resolvePhotosDir(), "src/main/res/values/strings.xml")
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(stringsFile)
        val cjkRegex = Regex("[\\u4E00-\\u9FFF\\u3040-\\u30FF]")

        val stringNodes = doc.getElementsByTagName("string")
        assertTrue("Expected comprehensive English string table", stringNodes.length >= 60)
        val stringKeys = mutableSetOf<String>()
        for (i in 0 until stringNodes.length) {
            val element = stringNodes.item(i)
            val name = element.attributes.getNamedItem("name")?.nodeValue.orEmpty()
            val value = element.textContent.orEmpty().trim()
            assertTrue("String key '$name' must use photos_ prefix", name.startsWith("photos_"))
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
            assertTrue("Plurals key '$name' must use photos_ prefix", name.startsWith("photos_"))
            assertTrue("Duplicate plurals key '$name'", pluralKeys.add(name))
            val text = element.textContent.orEmpty().trim()
            assertTrue("Plurals '$name' must not be empty", text.isNotEmpty())
            assertFalse("Plurals '$name' must not contain CJK", cjkRegex.containsMatchIn(text))
        }
    }

    @Test
    fun mainProductionSourcesEnforceReadOnlyScopeNoSafExportNoTelemetryNoLoggingAndSecretHygiene() {
        val mainSrc = File(resolvePhotosDir(), "src/main/java")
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
            "CreateDocument",
            "DocumentsContract",
            "ACTION_CREATE_DOCUMENT",
            "PhotosSafExporter",
            "android.util.Log",
            "println(",
            "printStackTrace(",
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

        val accountScreen = File(mainSrc, "app/acloudroid/suite/photos/ui/AccountScreen.kt")
            .readText(Charsets.UTF_8)
        assertFalse("AccountScreen must not persist secrets via rememberSaveable", accountScreen.contains("rememberSaveable"))
        assertTrue("AccountScreen must protect credential entry with FLAG_SECURE", accountScreen.contains("FLAG_SECURE"))
    }

    @Test
    fun mainManifestEnforcesZeroPermissionsNoBackupNoCleartextAndSingleLauncherActivity() {
        val manifestFile = File(resolvePhotosDir(), "src/main/AndroidManifest.xml")
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        val doc = factory.newDocumentBuilder().parse(manifestFile)
        val androidNs = "http://schemas.android.com/apk/res/android"

        val root = doc.documentElement
        assertEquals("", root.getAttributeNS(androidNs, "sharedUserId"))

        val forbiddenTags = listOf("uses-permission", "uses-permission-sdk-23", "permission")
        forbiddenTags.forEach { tag ->
            assertEquals("Expected zero <$tag> entries in main/offline manifest", 0, doc.getElementsByTagName(tag).length)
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
    }

    @Test
    fun liveFlavorManifestDeclaresOnlyInternetPermission() {
        val manifestFile = File(resolvePhotosDir(), "src/live/AndroidManifest.xml")
        assertTrue("Expected live flavor manifest", manifestFile.isFile)
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        val doc = factory.newDocumentBuilder().parse(manifestFile)
        val androidNs = "http://schemas.android.com/apk/res/android"

        val permissions = doc.getElementsByTagName("uses-permission")
        assertEquals("Live manifest must declare exactly INTERNET", 1, permissions.length)
        val perm = permissions.item(0) as org.w3c.dom.Element
        assertEquals("android.permission.INTERNET", perm.getAttributeNS(androidNs, "name"))

        assertEquals(0, doc.getElementsByTagName("uses-permission-sdk-23").length)
        assertEquals(0, doc.getElementsByTagName("application").length)
    }

    @Test
    fun offlineReleaseAndLiveFactoriesHaveZeroSyntheticFixturesAndStayFailClosed() {
        listOf("src/offlineRelease/java", "src/live/java").forEach { rel ->
            val dir = File(resolvePhotosDir(), rel)
            val files = dir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
            assertEquals("Expected single backend factory in $rel", 1, files.size)
            val content = files.single().readText(Charsets.UTF_8)
            assertTrue(
                "Expected DisconnectedReleasePhotosBackendFactory in $rel",
                content.contains("DisconnectedReleasePhotosBackendFactory.create()"),
            )
            assertFalse("Must not reference SyntheticDebugPhotosBackend in $rel", content.contains("SyntheticDebugPhotosBackend"))
            assertFalse("Must not reference synthetic IDs in $rel", content.contains("syn-photo-"))
            assertFalse("Must not reference synthetic 2FA code in $rel", content.contains("123456"))
        }
    }

    @Test
    fun gradleConfigPins64BitAbisAndSeparatesOfflineAndLiveFlavors() {
        val buildGradle = File(resolvePhotosDir(), "build.gradle.kts").readText(Charsets.UTF_8)
        assertTrue(buildGradle.contains("\"arm64-v8a\""))
        assertTrue(buildGradle.contains("\"x86_64\""))
        assertTrue(buildGradle.contains("create(\"offline\")"))
        assertTrue(buildGradle.contains("create(\"live\")"))
        assertTrue(buildGradle.contains("useLegacyPackaging = false"))
    }

    @Test
    fun narrowBridgePortNeverAcceptsUiSuppliedFilesystemPaths() {
        val portsFile = File(
            resolvePhotosDir(),
            "src/main/java/app/acloudroid/suite/photos/data/PhotosIntegrationPorts.kt",
        )
        val content = portsFile.readText(Charsets.UTF_8)
        assertTrue(content.contains("sealed interface PhotosBridgeResult"))
        assertTrue(content.contains("CommittedAfterCancel"))
        assertTrue(content.contains("PhotosMediaHandle"))
        assertTrue(content.contains("PhotosMediaStagingLease"))
        assertTrue(content.contains("publishStagedMediaWithPermit"))
        assertTrue(content.contains("PhotosAuthAttemptHandle"))
        assertTrue(content.contains("PhotosInitialPersistenceBinding"))
        assertTrue(content.contains("PhotosBridgeClientIdPolicy"))
        assertTrue(content.contains("STATUS_READ_FAILED: Byte = 0x02"))
        assertFalse("Bridge port must not accept java.io.File from UI", content.contains("java.io.File"))
        assertFalse("Bridge port must not accept java.nio.file.Path from UI", content.contains("java.nio.file.Path"))
        assertFalse("Bridge port must not accept android.net.Uri from UI", content.contains("android.net.Uri"))
        assertFalse(
            "Bridge port must not accept arbitrary/staged paths from UI",
            content.contains("targetPath") ||
                content.contains("outputPath") ||
                content.contains("stagedPath") ||
                content.contains("tempPath") ||
                content.contains("finalPath"),
        )
    }
}
