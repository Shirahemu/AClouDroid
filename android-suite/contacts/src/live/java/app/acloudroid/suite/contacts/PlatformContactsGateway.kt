package app.acloudroid.suite.contacts

import android.content.Context
/** No service fixture runtime or live connection in this build. */
internal object PlatformContactsGateway {
    @Suppress("UNUSED_PARAMETER")
    fun create(context: Context): ContactsGateway? = null
}
