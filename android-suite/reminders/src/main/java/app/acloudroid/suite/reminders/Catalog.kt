package app.acloudroid.suite.reminders

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale
import org.json.JSONObject

internal sealed interface Due {
    data object None : Due
    data class AllDay(val date: LocalDate) : Due
    data class Timed(val instant: Instant, val sourceZone: String?) : Due
}
internal data class ReminderList(val id:String, val name:String, val group:Boolean, val parent:String?)
internal data class Entry(val id:String, val title:String, val list:String, val done:Boolean,
                          val due:Due, val notes:String?, val recurrenceUnsupported:Boolean,
                          val completedAt:Instant?=null,val priority:Long?=null)
internal data class Catalog(val lists:List<ReminderList>, val entries:List<Entry>)
internal enum class Status { ALL, OPEN, COMPLETED }

internal fun decodeCatalog(bytes:ByteArray):Catalog {
    require(bytes.size in 1..524288)
    val root=JSONObject(bytes.toString(Charsets.UTF_8))
    fun JSONObject.optionalString(key:String):String?= if (isNull(key)) null else getString(key)
    val lists=root.getJSONArray("lists")
    val tasks=root.getJSONArray("tasks")
    require(lists.length()+tasks.length()<=400)
    val list=List(lists.length()){i->
        val obj=lists.getJSONObject(i)
        ReminderList(obj.getString("id"),obj.getString("name"),obj.getBoolean("isGroup"),obj.optionalString("parentId"))
    }
    val entries=List(tasks.length()){i->
        val obj=tasks.getJSONObject(i)
        val due=obj.getJSONObject("due")
        Entry(obj.getString("id"),obj.getString("title"),obj.getString("listId"),
            when(obj.getString("status")){"open"->false;"completed"->true;else->error("status")},
            when(due.getString("kind")){
                "none"->Due.None
                "allDay"->Due.AllDay(LocalDate.ofEpochDay(due.getLong("epochDay")))
                "instant"->Due.Timed(Instant.ofEpochMilli(due.getLong("epochMillis")),due.optionalString("zone"))
                else->error("deadline")
            },obj.optionalString("notes"),obj.getBoolean("recurrenceUnsupported"),
            if(obj.isNull("completedAtMillis"))null else Instant.ofEpochMilli(obj.getLong("completedAtMillis")),
            if(obj.isNull("priority"))null else obj.getLong("priority"))
    }
    require(list.map{it.id}.distinct().size==list.size && entries.map{it.id}.distinct().size==entries.size)
    require(entries.all{e->list.any{it.id==e.list&&!it.group}})
    return Catalog(list,entries)
}
internal fun Catalog.select(group:String?, list:String?, status:Status, query:String):List<Entry>{
    fun inGroup(id:String):Boolean {
        if(group==null)return true
        var parent=lists.firstOrNull{it.id==id}?.parent
        val seen=mutableSetOf<String>()
        while(parent!=null&&seen.add(parent)){
            if(parent==group)return true
            parent=lists.firstOrNull{it.id==parent}?.parent
        }
        return false
    }
    return entries.filter { row ->
        inGroup(row.list) && (list==null||row.list==list) &&
            (status==Status.ALL||row.done==(status==Status.COMPLETED)) &&
            row.title.contains(query.trim(),ignoreCase=true)
    }
}
internal fun Due.display(zone:ZoneId,locale:Locale):String?=when(this){
    Due.None->null
    is Due.AllDay->DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(locale).format(date)
    is Due.Timed->{
        val zoned=instant.atZone(zone)
        val local=DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM,FormatStyle.SHORT).withLocale(locale).format(zoned)
        "$local (${zoned.offset.id})"
    }
}

internal fun Entry.overdue(now:Instant,zone:ZoneId):Boolean = !done && when(val deadline=due){
    Due.None->false
    is Due.AllDay->deadline.date.isBefore(now.atZone(zone).toLocalDate())
    is Due.Timed->deadline.instant.isBefore(now)
}
internal fun Due.Timed.validSourceZone():Boolean = sourceZone==null || runCatching{ZoneId.of(sourceZone)}.isSuccess
