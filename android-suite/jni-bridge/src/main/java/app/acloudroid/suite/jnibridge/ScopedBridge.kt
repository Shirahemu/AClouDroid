package app.acloudroid.suite.jnibridge

enum class ScopedService { PHOTOS, DRIVE, NOTES, CALENDAR, CONTACTS, REMINDERS }
data class ScopedBridgeConfig(
    val service: ScopedService,
    val applicationId: String,
    val region: BridgeRegion,
    val maxConcurrentOps: Int = 8,
    val maxMediaHandles: Int = 64,
    val workerThreadCount: Int = 2,
) {
    internal fun validApplication(): Boolean {
        val expected = "app.acloudroid.suite." + service.name.lowercase(java.util.Locale.ROOT)
        return applicationId == expected || applicationId == "$expected.live"
    }
}
sealed class ScopedReadOperation(
    internal val service: ScopedService,
    internal val kind: String,
) {
    internal open fun fields(): Map<String, Any?> = mapOf("kind" to kind)
    data object PhotosPrimaryZone : ScopedReadOperation(ScopedService.PHOTOS,"PHOTOS_PRIMARY_ZONE")
    data class PhotosLibraryPage(val cursor: String? = null): ScopedReadOperation(ScopedService.PHOTOS,"PHOTOS_LIBRARY_PAGE") {
        override fun fields() = super.fields() + ("cursor" to cursor)
    }
    data object PhotosAlbums: ScopedReadOperation(ScopedService.PHOTOS,"PHOTOS_ALBUMS")
    data class PhotosAlbumAssets(val albumId: String,val cursor:String?=null): ScopedReadOperation(ScopedService.PHOTOS,"PHOTOS_ALBUM_ASSETS") {
        override fun fields() = super.fields() + mapOf("albumId" to albumId,"cursor" to cursor)
    }
    data object PhotosCounts: ScopedReadOperation(ScopedService.PHOTOS,"PHOTOS_COUNTS")
    data class DriveListFolder(val folderId:String,val localCursor:String?=null): ScopedReadOperation(ScopedService.DRIVE,"DRIVE_LIST_FOLDER") {
        override fun fields() = super.fields() + mapOf("folderId" to folderId,"localCursor" to localCursor)
    }
    data class DriveItemDetails(val itemId:String): ScopedReadOperation(ScopedService.DRIVE,"DRIVE_ITEM_DETAILS") {
        override fun fields() = super.fields() + ("itemId" to itemId)
    }
    data object NotesSnapshot: ScopedReadOperation(ScopedService.NOTES,"NOTES_SNAPSHOT")
    data object CalendarCollections: ScopedReadOperation(ScopedService.CALENDAR,"CALENDAR_COLLECTIONS")
    data class CalendarList(val day:String,val zone:String): ScopedReadOperation(ScopedService.CALENDAR,"CALENDAR_LIST") {
        override fun fields() = super.fields() + mapOf("day" to day,"zone" to zone)
    }
    data object ContactsStartup: ScopedReadOperation(ScopedService.CONTACTS,"CONTACTS_STARTUP")
    data object RemindersSnapshot: ScopedReadOperation(ScopedService.REMINDERS,"REMINDERS_SNAPSHOT")
}
