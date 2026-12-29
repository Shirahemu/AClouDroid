package app.acloudroid.suite.notes
import org.junit.Assert.*
import org.junit.Test
class NotesIndexTest {
    @Test fun identitiesAndSearch() {
        val index=NotesIndex(listOf(Folder("a","Same"),Folder("b","Same")),listOf(
            Note("1","a","Title","Mixed Needle","plain"),
            Note("2","b","Needle",null,"locked")),false)
        assertEquals(2,index.search(null," needle ").size)
        assertEquals("1",index.search("a","needle").single().id)
        assertEquals("2",index.search("b","").single().id)
        assertNull(index.detail("missing"))
    }
}
