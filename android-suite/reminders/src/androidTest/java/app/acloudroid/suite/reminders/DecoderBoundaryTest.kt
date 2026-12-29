package app.acloudroid.suite.reminders

import org.junit.Assert.*
import org.junit.Test

class DecoderBoundaryTest {
    private val raw="""{"lists":[{"id":"l","name":"Desk","isGroup":false,"parentId":null}],"tasks":[{"id":"r","listId":"l","title":"Sample","status":"completed","due":{"kind":"allDay","epochDay":1},"completedAtMillis":null,"priority":null,"notes":null,"recurrenceUnsupported":false}]}"""
    @Test fun strictNativeDataShape(){
        val catalog=decodeCatalog(raw.toByteArray())
        assertEquals(1,catalog.entries.size)
        assertTrue(catalog.entries.single().done)
        for(value in listOf(
            raw.replace("\"completed\"","\"unknown\""),
            raw.replace("\"epochDay\":1","\"epochDay\":\"1\""),
            raw.replace("\"name\":\"Desk\"","\"name\":\"Desk\",\"extra\":1"),
            raw.replace("\"listId\":\"l\"","\"listId\":\"missing\"")
        )){
            assertTrue(runCatching{decodeCatalog(value.toByteArray())}.isFailure)
        }
        assertTrue(runCatching{decodeCatalog(byteArrayOf(0xff.toByte()))}.isFailure)
    }
}
