package io.github.pstanar.pstotp.core.model

/**
 * Decides whether a scanned QR code should be handled now. The camera sees the same code on many consecutive
 * frames, and the app may reject it (a bad secret, an HOTP code): the scanner must neither handle it twice nor
 * stop for good after one rejection. A code is ignored for [windowMillis] after it was last handled; a
 * different code is handled at once, and the same one again once the window has passed. Once a code has been
 * **accepted** (the entry was added) nothing is handled any more: the window only covers rejections, so a slow
 * "add" can never be followed by a second add of the same code.
 *
 * Pass a monotonic clock (SystemClock.elapsedRealtime): the wall clock can jump backwards.
 */
class ScanDebouncer(private val windowMillis: Long = 2_000) {
    private var lastValue: String? = null
    private var lastHandledAt = 0L
    private var accepted = false

    @Synchronized
    fun markAccepted() {
        accepted = true
    }

    @Synchronized
    fun shouldHandle(value: String, nowMillis: Long): Boolean {
        if (accepted) return false
        if (value == lastValue && nowMillis - lastHandledAt < windowMillis) return false
        lastValue = value
        lastHandledAt = nowMillis
        return true
    }
}

/** Picks the account QR code out of everything a photo or camera frame contained. */
object OtpauthScan {
    private const val SINGLE = "otpauth://"
    private const val MIGRATION = "otpauth-migration://"

    /**
     * The first value that is an account code: an `otpauth://` URI (one account) or Google Authenticator's
     * `otpauth-migration://` link (many). A URL or other text QR code next to it must not hide it.
     */
    fun firstAccountCode(rawValues: List<String?>): String? =
        rawValues.firstOrNull { it != null && (it.startsWith(SINGLE) || it.startsWith(MIGRATION)) }

    /** Whether [code] is a Google Authenticator migration link, which goes through the import preview. */
    fun isMigration(code: String): Boolean = code.startsWith(MIGRATION)

    /**
     * How many accounts a migration link holds, also ones an import would leave out; 0 when it is damaged or not a
     * migration link (never throws).
     */
    fun migrationAccountCount(link: String): Int =
        try {
            val skipped = mutableListOf<SkippedEntry>()
            (ExternalImports.tryParseGoogleAuthMigration(link, skipped)?.size ?: 0) + skipped.size
        } catch (_: Exception) {
            0
        }
}
