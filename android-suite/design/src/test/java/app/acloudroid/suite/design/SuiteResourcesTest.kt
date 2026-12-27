package app.acloudroid.suite.design

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class SuiteResourcesTest {

    @Test
    fun englishDefaultStringsAreCompletePrefixedAndFreeOfHardcodedCjk() {
        val candidates = listOf(
            File("src/main/res/values/strings.xml"),
            File("design/src/main/res/values/strings.xml"),
            File("android-suite/design/src/main/res/values/strings.xml"),
        )
        val stringsFile = candidates.firstOrNull { it.isFile }
            ?: error("Could not locate values/strings.xml from ${File(".").absolutePath}")

        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(stringsFile)
        val nodes = doc.getElementsByTagName("string")
        assertTrue("Expected non-empty string table", nodes.length >= 20)

        val cjkRegex = Regex("[\\u4E00-\\u9FFF\\u3040-\\u30FF]")
        val keys = mutableSetOf<String>()

        for (i in 0 until nodes.length) {
            val element = nodes.item(i)
            val name = element.attributes.getNamedItem("name")?.nodeValue.orEmpty()
            val value = element.textContent.orEmpty().trim()

            assertTrue("Resource key '$name' must use suite_design_ prefix", name.startsWith("suite_design_"))
            assertTrue("Duplicate resource key '$name'", keys.add(name))
            assertTrue("Resource '$name' must not be empty", value.isNotEmpty())
            assertFalse(
                "English default '$name' must not contain hardcoded CJK text: $value",
                cjkRegex.containsMatchIn(value),
            )
            assertFalse(
                "Resource '$name' must not contain raw exception phrasing: $value",
                value.contains("Exception") || value.contains("StackTrace"),
            )
        }
    }
}
