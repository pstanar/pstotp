package io.github.pstanar.pstotp.core.model

import io.github.pstanar.pstotp.core.crypto.Base32
import io.github.pstanar.pstotp.core.crypto.TotpGenerator

/**
 * Validation for a new entry, however it arrives: typed in, pasted, scanned, or read from an import file.
 *
 * A secret that is not decodable Base32, a period of 0 or an unknown algorithm used to be accepted and then
 * failed every time the card generated a code. Rejecting them up front means an unusable entry is never stored.
 * (The iOS client does the same: `EntryValidation`.)
 */
object EntryValidation {

    private val SECRET_NOISE = Regex("[\\s=-]")

    /**
     * The canonical form of a typed or imported secret: whitespace, "-" separators and "=" padding dropped, upper
     * case. Android's Base32 decoder tolerates all of those, but the web client's only skips "=" and spaces, so a
     * secret stored with a dash would throw there after a sync. Storing the canonical form keeps every client able
     * to read it.
     */
    fun normalizedSecret(raw: String): String = raw.replace(SECRET_NOISE, "").uppercase()

    /**
     * A query parameter as a whole number: [fallback] when absent. A value that is present but not made of digits
     * ("abc", "8x", "", "-6", "6.5") is an error, not a silent default: `digits=8x` quietly becoming 6 digits
     * would give wrong codes with no hint why.
     *
     * @throws IllegalArgumentException
     */
    fun parseWholeNumber(raw: String?, fallback: Int, name: String): Int {
        if (raw == null) return fallback
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty() && trimmed.all { it in '0'..'9' }) { "$name must be a whole number" }
        return trimmed.toIntOrNull() ?: throw IllegalArgumentException("$name is too large")
    }

    /**
     * Checks [entry] and returns it with a normalised secret and algorithm.
     *
     * @throws IllegalArgumentException with a message fit to show the user
     */
    fun validated(entry: VaultEntryPlaintext): VaultEntryPlaintext {
        val secret = normalizedSecret(entry.secret)
        require(secret.isNotEmpty()) { "Secret key is required" }
        val key = try {
            Base32.decode(secret)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("Secret key is not valid Base32")
        }
        require(key.isNotEmpty()) { "Secret key is not valid Base32" }
        require(entry.digits in 4..10) { "Digits must be between 4 and 10" }
        require(entry.period > 0) { "Period must be a positive number" }
        val algorithm = entry.algorithm.uppercase()
        require(algorithm in TotpGenerator.SUPPORTED_ALGORITHMS) { "Unsupported algorithm: ${entry.algorithm}" }
        return entry.copy(secret = secret, algorithm = algorithm)
    }

    /**
     * Validates every entry of an import, so a file with one bad account fails as a whole and names it, instead
     * of importing part of it.
     */
    fun validatedImport(entries: List<VaultEntryPlaintext>): List<VaultEntryPlaintext> =
        entries.map { entry ->
            try {
                validated(entry)
            } catch (e: IllegalArgumentException) {
                val who = listOf(entry.issuer, entry.accountName).filter { it.isNotBlank() }.joinToString(" / ")
                throw IllegalArgumentException("${who.ifEmpty { "An account" }}: ${e.message}")
            }
        }
}
