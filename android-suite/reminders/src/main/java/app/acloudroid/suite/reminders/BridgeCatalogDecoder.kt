package app.acloudroid.suite.reminders

import java.time.Instant
import java.time.LocalDate
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import org.json.JSONObject

internal fun decodeCatalog(bytes:ByteArray):Catalog {
    require(bytes.size in 1..524288)
    val decoded=Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
    val root=JSONObject(decoded)
    fun JSONObject.fields(vararg names:String){require(keys().asSequence().toSet()==names.toSet())}
    fun JSONObject.strictText(key:String,max:Int=4096):String{
        val text=get(key) as? String ?: error("invalid text")
        require(text.toByteArray(Charsets.UTF_8).size<=max)
        return text
    }
    fun JSONObject.optionalString(key:String):String?=if(isNull(key))null else strictText(key)
    fun JSONObject.strictNumber(key:String):Long=when(val v=get(key)){is Int->v.toLong();is Long->v;else->error("invalid number")}
    root.fields("lists","tasks")
    val lists=root.getJSONArray("lists")
    val tasks=root.getJSONArray("tasks")
    require(lists.length()+tasks.length()<=400)
    val list=List(lists.length()){i->
        val obj=lists.getJSONObject(i)
        obj.fields("id","name","isGroup","parentId")
        ReminderList(obj.strictText("id",256),obj.strictText("name"),obj.get("isGroup") as? Boolean?:error("invalid group"),obj.optionalString("parentId"))
    }
    val entries=List(tasks.length()){i->
        val obj=tasks.getJSONObject(i)
        obj.fields("id","listId","title","status","due","completedAtMillis","priority","notes","recurrenceUnsupported")
        val due=obj.getJSONObject("due")
        Entry(obj.strictText("id",256),obj.strictText("title"),obj.strictText("listId",256),
            when(obj.strictText("status")){"open"->false;"completed"->true;else->error("status")},
            when(due.strictText("kind")){
                "none"->{due.fields("kind");Due.None}
                "allDay"->{due.fields("kind","epochDay");Due.AllDay(LocalDate.ofEpochDay(due.strictNumber("epochDay")))}
                "instant"->{due.fields("kind","epochMillis","zone");Due.Timed(Instant.ofEpochMilli(due.strictNumber("epochMillis")),due.optionalString("zone"))}
                else->error("deadline")
            },obj.optionalString("notes"),obj.get("recurrenceUnsupported") as? Boolean?:error("invalid recurrence"),
            if(obj.isNull("completedAtMillis"))null else Instant.ofEpochMilli(obj.strictNumber("completedAtMillis")),
            if(obj.isNull("priority"))null else obj.strictNumber("priority"))
    }
    require(list.map{it.id}.distinct().size==list.size && entries.map{it.id}.distinct().size==entries.size)
    require(entries.all{e->list.any{it.id==e.list&&!it.group}})
    return Catalog(list,entries)
}
