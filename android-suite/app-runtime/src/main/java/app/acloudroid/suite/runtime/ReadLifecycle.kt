package app.acloudroid.suite.runtime

/**
 * Presentation-only gate, not session/transport authority. Call from one UI
 * thread; dropping a ticket discards UI publication, not native terminal
 * outcomes. Native logout/close must still drain and establish cleanup.
 *
 * A reducer instance belongs to an Activity/runtime owner; never saved to disk.
 * No user content, authentication fields, raw errors, or platform handles here.
 */
class ReadLifecycle {
    enum class Phase { INITIALIZING, DISCONNECTED, CONSENTED, READING, READY, CLEANING, CLEANUP_PENDING, CLOSED }
    class Ticket internal constructor(internal val owner: Any, internal val epoch: Long)
    private val owner = Any()
    private var epoch = 0L
    private var active: Ticket? = null
    var phase = Phase.INITIALIZING
        private set

    private fun invalidate(): Boolean {
        active = null
        if (epoch == Long.MAX_VALUE) {
            phase = Phase.CLOSED
            return false
        }
        epoch += 1
        return true
    }

    /** Native cold-start storage purge must already have completed. */
    fun initialized(clean: Boolean) {
        if (phase != Phase.INITIALIZING) return
        phase = if (clean) Phase.DISCONNECTED else Phase.CLEANUP_PENDING
    }

    fun consent(): Boolean {
        if (phase != Phase.DISCONNECTED) return false
        phase = Phase.CONSENTED
        return true
    }

    fun beginRead(): Ticket? {
        if (phase != Phase.CONSENTED && phase != Phase.READY) return null
        if (!invalidate()) return null
        val ticket = Ticket(owner, epoch)
        active = ticket
        phase = Phase.READING
        return ticket
    }

    /** Accept or discard a result. Caller retains responsibility for wiping buffers. */
    fun completeRead(ticket: Ticket, success: Boolean): Boolean {
        if (phase != Phase.READING || active !== ticket || ticket.owner !== owner || ticket.epoch != epoch) return false
        active = null
        phase = if (success) Phase.READY else Phase.CONSENTED
        return true
    }

    /** Call synchronously before clearing displayed data and requesting native drain. */
    fun beginCleanup(): Ticket? {
        if (phase == Phase.CLEANING || phase == Phase.CLOSED) return null
        if (!invalidate()) return null
        val ticket = Ticket(owner, epoch)
        active = ticket
        phase = Phase.CLEANING
        return ticket
    }

    /** Match the exact cleanup attempt; stale completion cannot unlock a new attempt. */
    fun completeCleanup(ticket: Ticket, clean: Boolean): Boolean {
        if (phase != Phase.CLEANING || active !== ticket || ticket.owner !== owner || ticket.epoch != epoch) return false
        active = null
        phase = if (clean) Phase.DISCONNECTED else Phase.CLEANUP_PENDING
        return true
    }

    /** Permanently reject late UI publication after Activity destruction. */
    fun destroy() {
        invalidate()
        phase = Phase.CLOSED
    }
}
