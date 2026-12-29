package app.acloudroid.suite.contacts

/** All calls except requestCancel execute on a single dedicated background worker. */
internal interface ContactsGateway {
    fun initialize(): Boolean
    fun read(): NativeDirectory?
    fun requestCancel()
    fun cleanup(): Boolean
    fun close()
}
