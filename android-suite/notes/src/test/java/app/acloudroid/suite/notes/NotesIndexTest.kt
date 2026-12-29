package app.acloudroid.suite.notes

import org.junit.Assert.*
import org.junit.Test

class NotesIndexTest {
    private val sample = "sample-1\tOne\tTitle\tMixed Needle\nsample-2\tTwo\tNeedle\tBody\n"
    @Test fun filterAndDetail() {
        val index = requireNotNull(NotesIndex.parse(sample))
        assertEquals(listOf("One", "Two"), index.folders)
        assertEquals(2, index.search(null, " NEEDLE ").size)
        assertEquals("sample-1", index.search("One", "needle").single().id)
        assertEquals("Title", index.detail("sample-1")?.title)
        assertNull(index.detail("missing"))
        assertTrue(index.search("missing", "").isEmpty())
    }
    @Test fun rejectMalformedAndDuplicate() {
        listOf("", "bad", sample + sample, sample.replace("Title", " "), sample.repeat(1000),
            sample.replace("Mixed", "Mixed\r")).forEach { assertNull(NotesIndex.parse(it)) }
    }
}
