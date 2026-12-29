package app.acloudroid.suite.runtime

import org.junit.Assert.*
import org.junit.Test

class ReadLifecycleTest {
    @Test fun consentAndRead() {
        val x = ReadLifecycle()
        assertNull(x.beginRead())
        assertFalse(x.consent())
        x.initialized(true)
        assertTrue(x.consent())
        val t = requireNotNull(x.beginRead())
        assertNull(x.beginRead())
        assertTrue(x.completeRead(t, true))
        assertFalse(x.completeRead(t, true))
        assertEquals(ReadLifecycle.Phase.READY,x.phase)
    }
    @Test fun cancelAndRetryRejectLateReadAndCleanup() {
        val x = ReadLifecycle()
        x.initialized(true); x.consent()
        val a = requireNotNull(x.beginRead())
        val c = requireNotNull(x.beginCleanup())
        assertFalse(x.completeRead(a,true))
        assertFalse(x.consent())
        assertTrue(x.completeCleanup(c,false))
        assertNull(x.beginRead())
        val d = requireNotNull(x.beginCleanup())
        assertFalse(x.completeCleanup(c,true))
        assertTrue(x.completeCleanup(d,true))
        x.consent()
        val b = requireNotNull(x.beginRead())
        assertFalse(x.completeRead(a,true))
        assertTrue(x.completeRead(b,true))
    }
    @Test fun ownersAreSeparateAndRecreationNeverRestores() {
        val x = ReadLifecycle(); val y = ReadLifecycle()
        x.initialized(true); x.consent()
        y.initialized(true); y.consent()
        val a = requireNotNull(x.beginRead())
        val b = requireNotNull(y.beginRead())
        assertFalse(y.completeRead(a,true))
        x.destroy()
        assertFalse(x.completeRead(a,true))
        assertTrue(y.completeRead(b,true))
        assertEquals(ReadLifecycle.Phase.INITIALIZING, ReadLifecycle().phase)
    }
    @Test fun dirtyColdStartRequiresConfirmedCleanup() {
        val x = ReadLifecycle()
        x.initialized(false)
        assertFalse(x.consent()); assertNull(x.beginRead())
        x.initialized(true)
        assertFalse(x.consent())
        assertTrue(x.completeCleanup(requireNotNull(x.beginCleanup()),true))
        assertTrue(x.consent())
    }
}
