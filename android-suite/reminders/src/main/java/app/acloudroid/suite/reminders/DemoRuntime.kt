package app.acloudroid.suite.reminders

internal interface DemoRuntime {
    // Called on one bounded Activity-owned worker only.
    fun open():Catalog?
    fun cancel()
    fun cleanup():Boolean
}
