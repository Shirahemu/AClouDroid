package app.acloudroid.suite.notes

internal data class Note(val id: String, val folder: String, val title: String, val body: String)

/** Accepts the packaged synthetic resource only. No external Intent or storage input. */
internal class NotesIndex private constructor(private val records: List<Note>) {
    val folders = records.map { it.folder }.distinct()
    fun detail(id: String?): Note? = records.firstOrNull { it.id == id }
    fun search(folder: String?, query: String): List<Note> {
        val term = query.trim()
        return records.filter { (folder == null || it.folder == folder) &&
            (it.title.contains(term, ignoreCase = true) || it.body.contains(term, ignoreCase = true)) }
    }
    companion object {
        fun parse(sample: String): NotesIndex? {
            if (sample.length !in 1..16384) return null
            val lines = sample.removeSuffix("\n").split('\n')
            if (lines.size > 64) return null
            val seen = mutableSetOf<String>()
            val notes = lines.map { line ->
                val f = line.split('\t')
                if (f.size != 4 || f.any { it.isBlank() || it.any(Char::isISOControl) } ||
                    !f[0].matches(Regex("sample-[0-9]+")) || !seen.add(f[0])) return null
                Note(f[0], f[1], f[2], f[3])
            }
            return NotesIndex(notes)
        }
    }
}
