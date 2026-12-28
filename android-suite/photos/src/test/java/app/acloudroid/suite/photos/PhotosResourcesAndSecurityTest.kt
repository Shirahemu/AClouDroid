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
    fun mainProductionSourcesHaveNoHardcodedVisibleUiLiteralsNetworkFetchOrSecretPersistence() {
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
    fun manifestEnforcesLeastPrivilegeNoBackupNoCleartextAndSingleLauncherActivity() {
        val manifestFile = File(resolvePhotosDir(), "src/main/AndroidManifest.xml")
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        val doc = factory.newDocumentBuilder().parse(manifestFile)
        val androidNs = "http://schemas.android.com/apk/res/android"

        val root = doc.documentElement
        assertEquals("", root.getAttributeNS(androidNs, "sharedUserId"))

        val forbiddenTags = listOf("uses-permission", "uses-permission-sdk-23", "permission")
        forbiddenTags.forEach { tag ->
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
    }

    @Test
    fun releaseSourceSetHasZeroSyntheticFixturesAndRefusesFakeLogin() {
        val releaseSrc = File(resolvePhotosDir(), "src/release/java")
        val releaseFiles = releaseSrc.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .toList()
        assertEquals("Expected release backend factory", 1, releaseFiles.size)

        val content = releaseFiles.single().readText(Charsets.UTF_8)
        assertTrue(content.contains("isDebugFixtureBackend: Boolean = false"))
        assertTrue(content.contains("PhotosErrorCode.BackendUnavailable"))
        assertTrue(content.contains("PhotosLibraryLoadResult.Disconnected"))
        assertFalse(content.contains("SyntheticDebugPhotosBackend"))
        assertFalse(content.contains("syn-photo-"))
        assertFalse(content.contains("123456"))
    }
}
