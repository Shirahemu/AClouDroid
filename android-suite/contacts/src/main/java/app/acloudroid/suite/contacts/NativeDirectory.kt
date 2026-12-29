package app.acloudroid.suite.contacts

import org.json.JSONObject
import java.text.Collator
import java.util.Locale

/** DTO is a native projection, not an Apple wire parser. No raw payload logging. */
internal class NativeValue(val label: String, val value: String)
internal class NativeCard(
    val id: String, val name: String, val organization: String,
    val phones: List<NativeValue>, val emails: List<NativeValue>, val addresses: List<NativeValue>,
)
internal class NativeGroup(val id: String, val name: String, val contactIds: Set<String>)
internal class NativeDirectory(val contacts: List<NativeCard>, val groups: List<NativeGroup>) {
    fun search(query: String, groupId: String?): List<NativeCard> {
        if (query.length > 64) return emptyList()
        val group = groupId?.let { key -> groups.firstOrNull { it.id == key } ?: return emptyList() }
        val needle = query.trim()
        return contacts.filter { card ->
            (group == null || card.id in group.contactIds) &&
                (card.name.contains(needle, true) || card.organization.contains(needle, true) ||
                 (card.phones + card.emails).any { it.value.contains(needle, true) })
        }
    }
    companion object {
        fun parse(projection: String): NativeDirectory? {
            if (projection.length > 262144 || projection.toByteArray(Charsets.UTF_8).size > 262144) return null
            return try {
                fun strictKeys(v: JSONObject, names: Set<String>) {
                    require(v.keys().asSequence().toSet() == names)
                }
                fun text(v: JSONObject, key: String): String {
                    val s = v.get(key) as? String ?: error("invalid DTO")
                    require(s.toByteArray(Charsets.UTF_8).size <= 512)
                    require(s.none { (it.isISOControl() && it != '\n') || it in '\u202A'..'\u202E' || it in '\u2066'..'\u2069' })
                    return s
                }
                fun id(v: JSONObject): String = text(v,"id").also { require(it.matches(Regex("[a-zA-Z0-9_-]{1,128}"))) }
                fun values(v: JSONObject, key: String): List<NativeValue> {
                    val a = v.getJSONArray(key)
                    require(a.length() <= 16)
                    return (0 until a.length()).map { i ->
                        val field = a.getJSONObject(i)
                        strictKeys(field,setOf("label","value"))
                        NativeValue(text(field,"label"),text(field,"value"))
                    }
                }
                val root = JSONObject(projection)
                strictKeys(root,setOf("contacts","groups"))
                val cards = root.getJSONArray("contacts")
                val groups = root.getJSONArray("groups")
                require(cards.length() <= 256 && groups.length() <= 128)
                val keys = mutableSetOf<String>()
                val records = (0 until cards.length()).map { i ->
                    val v = cards.getJSONObject(i)
                    strictKeys(v,setOf("id","name","organization","phones","emails","addresses"))
                    val key = id(v)
                    require(keys.add(key))
                    NativeCard(key,text(v,"name"),text(v,"organization"),values(v,"phones"),values(v,"emails"),values(v,"addresses"))
                }
                val groupKeys = mutableSetOf<String>()
                val grouped = (0 until groups.length()).map { i ->
                    val v = groups.getJSONObject(i)
                    strictKeys(v,setOf("id","name","contactIds"))
                    val key = id(v)
                    require(groupKeys.add(key))
                    val members = v.getJSONArray("contactIds")
                    require(members.length() <= 256)
                    val unique = mutableSetOf<String>()
                    for (j in 0 until members.length()) {
                        val member = members.get(j) as? String ?: error("invalid DTO")
                        require(member in keys && unique.add(member))
                    }
                    NativeGroup(key,text(v,"name"),unique.toSet())
                }
                val collator = Collator.getInstance(Locale.getDefault())
                NativeDirectory(records.sortedWith { a,b -> collator.compare(a.name,b.name).takeIf { it != 0 } ?: a.id.compareTo(b.id) },grouped)
            } catch (_: Exception) { null }
        }
    }
}
