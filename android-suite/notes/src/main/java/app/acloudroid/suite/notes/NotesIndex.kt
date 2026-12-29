package app.acloudroid.suite.notes

import org.json.JSONObject

internal data class Note(val id:String,val folderId:String,val title:String,val body:String?,val state:String)
internal data class Folder(val id:String,val title:String)
internal class NotesIndex internal constructor(val folders:List<Folder>,private val records:List<Note>,val more:Boolean) {
    fun detail(id:String?):Note? = records.firstOrNull { it.id==id }
    fun search(folder:String?,query:String):List<Note> = records.filter {
        (folder==null || it.folderId==folder) &&
            (it.title.contains(query.trim(),ignoreCase=true) || it.body?.contains(query.trim(),ignoreCase=true)==true)
    }
    companion object {
        // Shared native gateway emits a bounded service DTO, not raw wire records.
        fun decode(bytes:ByteArray):NotesIndex? = try {
            require(bytes.size in 1..262144)
            val root=JSONObject(bytes.decodeToString(throwOnInvalidSequence=true))
            require(root.keys().asSequence().toSet()==setOf("folders","notes","moreAvailable"))
            val fa=root.getJSONArray("folders")
            val na=root.getJSONArray("notes")
            require(fa.length()+na.length()<=100)
            val ids=mutableSetOf<String>()
            val folders=(0 until fa.length()).map {
                val row=fa.getJSONObject(it)
                val id=row.getString("id")
                require(id.length in 1..256 && ids.add(id))
                Folder(id,row.getString("title").also { require(it.length<=1024) })
            }
            val folderIds=folders.map { it.id }.toSet()
            val notes=(0 until na.length()).map {
                val row=na.getJSONObject(it)
                val id=row.getString("id")
                val folder=row.getString("folderId")
                val state=row.getString("state")
                require(id.length in 1..256 && ids.add(id) && folder in folderIds)
                require(state in setOf("plain","locked","unsupported","plainFormattingOmitted"))
                val body=if(row.isNull("body")) null else row.getString("body")
                require((body==null)==(state=="locked" || state=="unsupported") && (body?.length?:0)<=65536)
                val title=row.getString("title")
                require(title.length<=1024 && (state!="locked" || title.isEmpty()))
                Note(id,folder,title,body,state)
            }
            NotesIndex(folders,notes,root.getBoolean("moreAvailable"))
        } catch (_:Exception) { null }
    }
}
