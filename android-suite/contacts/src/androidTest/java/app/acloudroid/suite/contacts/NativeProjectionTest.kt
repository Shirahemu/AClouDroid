package app.acloudroid.suite.contacts

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class NativeProjectionTest {
    private val a = """{"id":"a01","name":"Élan","organization":"","phones":[{"label":"Work","value":"not a phone"}],"emails":[],"addresses":[]}"""
    private val b = """{"id":"b02","name":"Élan","organization":"","phones":[],"emails":[],"addresses":[]}"""

    @Test fun distinctSameNamesAndGroupSelection() {
        val d = requireNotNull(NativeDirectory.parse("""{"contacts":[$a,$b],"groups":[{"id":"g","name":"Group","contactIds":["b02"]}]}"""))
        assertEquals(2, d.search("ÉLAN",null).size)
        assertEquals("b02",d.search("","g").single().id)
        assertEquals("a01",d.search("not a phone",null).single().id)
        assertTrue(d.search("","unknown").isEmpty())
    }

    @Test fun rejectAuthorityFieldsDuplicatesAndOverlongInput() {
        val invalid = listOf(
            """{"contacts":[$a,$a],"groups":[]}""",
            """{"contacts":[$a],"groups":[{"id":"g","name":"Group","contactIds":["unknown"]}]}""",
            """{"contacts":[$a],"groups":[],"syncToken":"forbidden"}""",
            """{"contacts":[{"id":"a01","name":"invalid","organization":"","phones":[],"emails":[],"addresses":[],"url":"https://example.invalid"}],"groups":[]}""",
            "x".repeat(262145),
            """{"contacts":[$a],"groups":[{"id":"g","name":"Group","contactIds":["a01","a01"]}]}""",
        )
        invalid.forEach { assertNull(NativeDirectory.parse(it)) }
    }
}
