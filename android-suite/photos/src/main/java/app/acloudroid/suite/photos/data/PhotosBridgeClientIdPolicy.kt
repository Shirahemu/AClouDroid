package app.acloudroid.suite.photos.data

/**
 * Strict `clientId` contract per lead decision:
 * - Length 1..64 inclusive.
 * - ASCII `[A-Za-z0-9_-]` only.
 * - Zero truncation and zero normalization (whitespace, Unicode, or >64 chars fail closed).
 */
object PhotosBridgeClientIdPolicy {
    const val MIN_LENGTH: Int = 1
    const val MAX_LENGTH: Int = 64

    fun isValid(raw: String): Boolean {
        if (raw.length !in MIN_LENGTH..MAX_LENGTH) return false
        for (ch in raw) {
            val isAsciiAlphaNum = (ch in 'A'..'Z') || (ch in 'a'..'z') || (ch in '0'..'9')
            if (!isAsciiAlphaNum && ch != '_' && ch != '-') {
                return false
            }
        }
        return true
    }

    fun requireValid(raw: String): String {
        require(isValid(raw)) {
            "Invalid clientId: must be 1..64 ASCII [A-Za-z0-9_-] without truncation or normalization"
        }
        return raw
    }
}
