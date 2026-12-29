package app.acloudroid.suite.contacts

internal data class Card(val id: String, val name: String, val mail: String)
internal object Directory {
    fun parse(data: String): List<Card>? {
        if (data.length > 8192) return null
        val rows = data.removeSuffix("\n").split('\n')
        if (rows.size > 64) return null
        val seen = mutableSetOf<String>()
        return rows.map {
            val p = it.split('\t')
            if (p.size != 3 || !p[0].matches(Regex("[a-z0-9]{1,16}")) ||
                !seen.add(p[0]) || !p[1].matches(Regex("[A-Za-z ]{1,64}")) ||
                p[1].isBlank() || !p[2].matches(Regex("[a-z]{1,32}@example[.]invalid"))) return null
            Card(p[0], p[1], p[2])
        }.sortedBy { it.name }
    }
    fun search(cards: List<Card>, query: String): List<Card> =
        if (query.length > 64) emptyList() else cards.filter {
            it.name.contains(query.trim(), ignoreCase = true) || it.mail.contains(query.trim(), ignoreCase = true)
        }
}
