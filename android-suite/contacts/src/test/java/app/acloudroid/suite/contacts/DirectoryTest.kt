package app.acloudroid.suite.contacts

import org.junit.Assert.*
import org.junit.Test

class DirectoryTest {
    private val rows = "b2\tBeta\tb@example.invalid\na1\tAlpha\ta@example.invalid\n"
    @Test fun sortAndSearch() {
        val cards = requireNotNull(Directory.parse(rows))
        assertEquals(listOf("a1", "b2"), cards.map { it.id })
        assertEquals("Alpha", Directory.search(cards, " A@ ").single().name)
        assertTrue(Directory.search(cards, "q".repeat(65)).isEmpty())
    }
    @Test fun rejectsInvalidDirectoryAtomically() {
        for (invalid in listOf(rows + rows, "a\tA\treal@site.test", "z".repeat(8193), rows + "bad")) {
            assertNull(Directory.parse(invalid))
        }
    }
}
