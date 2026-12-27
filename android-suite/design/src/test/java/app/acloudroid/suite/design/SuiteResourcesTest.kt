package app.acloudroid.suite.design

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class SuiteResourcesTest {

    private fun resolveDesignDir(): File {
        val candidates = listOf(
            File("."),
            File("design"),
            File("android-suite/design"),
        )
        return candidates.firstOrNull { File(it, "src/main/res/values/strings.xml").isFile }
            ?: error("Could not locate design module root from ${File(".").absolutePath}")
    }

    @Test
    fun englishDefaultStringsAndPluralsAreCompletePrefixedAndFreeOfHardcodedCjk() {
        val stringsFile = File(resolveDesignDir(), "src/main/res/values/strings.xml")
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(stringsFile)
        val cjkRegex = Regex("[\\u4E00-\\u9FFF\\u3040-\\u30FF]")

        val stringNodes = doc.getElementsByTagName("string")
        assertTrue("Expected non-empty string table", stringNodes.length >= 20)
        val stringKeys = mutableSetOf<String>()
        for (i in 0 until stringNodes.length) {
            val element = stringNodes.item(i)
            val name = element.attributes.getNamedItem("name")?.nodeValue.orEmpty()
            val value = element.textContent.orEmpty().trim()
            assertTrue("String key '$name' must use suite_design_ prefix", name.startsWith("suite_design_"))
            assertTrue("Duplicate string key '$name'", stringKeys.add(name))
            assertTrue("String '$name' must not be empty", value.isNotEmpty())
            assertFalse("English default '$name' must not contain CJK: $value", cjkRegex.containsMatchIn(value))
            assertFalse(
                "String '$name' must not contain raw exception phrasing: $value",
                value.contains("Exception") || value.contains("StackTrace"),
            )
        }

        val pluralNodes = doc.getElementsByTagName("plurals")
        assertTrue("Expected at least one plurals resource", pluralNodes.length >= 1)
        val pluralKeys = mutableSetOf<String>()
        for (i in 0 until pluralNodes.length) {
            val element = pluralNodes.item(i)
            val name = element.attributes.getNamedItem("name")?.nodeValue.orEmpty()
            assertTrue("Plurals key '$name' must use suite_design_ prefix", name.startsWith("suite_design_"))
            assertTrue("Duplicate plurals key '$name'", pluralKeys.add(name))
            val text = element.textContent.orEmpty().trim()
            assertTrue("Plurals '$name' must not be empty", text.isNotEmpty())
            assertFalse("Plurals '$name' must not contain CJK", cjkRegex.containsMatchIn(text))
        }
    }

    @Test
    fun productionSourcesHaveNoHardcodedVisibleUiLiterals() {
        val mainSrc = File(resolveDesignDir(), "src/main/java")
        val productionFiles = mainSrc.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .filterNot { it.path.contains("${File.separator}preview${File.separator}") }
            .toList()

        assertTrue("Expected production Kotlin files", productionFiles.isNotEmpty())

        val hardcodedTextRegex = Regex("""\bText\s*\(\s*(?:text\s*=\s*)?"""")
        val hardcodedCdRegex = Regex("""\bcontentDescription\s*=\s*"""")
        val cjkRegex = Regex("[\\u4E00-\\u9FFF\\u3040-\\u30FF]")

        productionFiles.forEach { file ->
            val content = file.readText(Charsets.UTF_8)
            assertFalse(
                "Hardcoded visible Text literal in production file ${file.name}",
                hardcodedTextRegex.containsMatchIn(content),
            )
            assertFalse(
                "Hardcoded contentDescription literal in production file ${file.name}",
                hardcodedCdRegex.containsMatchIn(content),
            )
            assertFalse(
                "Hardcoded '99+' badge literal in production file ${file.name}",
                content.contains("\"99+\""),
            )
            assertFalse(
                "Hardcoded CJK text in production file ${file.name}",
                cjkRegex.containsMatchIn(content),
            )
        }
    }

    @Test
    fun previewSourcesStaySyntheticAndFreeOfCjkOrRealAccountData() {
        val previewDir = File(resolveDesignDir(), "src/main/java/app/acloudroid/suite/design/preview")
        val previewFiles = previewDir.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .toList()
        assertTrue("Expected preview Kotlin files", previewFiles.isNotEmpty())

        val cjkRegex = Regex("[\\u4E00-\\u9FFF\\u3040-\\u30FF]")
        val emailRegex = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
        previewFiles.forEach { file ->
            val content = file.readText(Charsets.UTF_8)
            assertFalse("CJK text in preview file ${file.name}", cjkRegex.containsMatchIn(content))
            assertFalse("Email/account literal in preview file ${file.name}", emailRegex.containsMatchIn(content))
        }
    }
}
