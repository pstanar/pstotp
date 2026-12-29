package io.github.pstanar.pstotp.core.model

import io.github.pstanar.pstotp.core.crypto.Base32
import io.github.pstanar.pstotp.core.crypto.TotpGenerator
import org.json.JSONObject

/** An account an import left out, and why. */
data class SkippedEntry(val name: String, val reason: String)

/** An import split into the accounts that can be used and the ones left out. */
data class CheckedImport(val valid: List<VaultEntryPlaintext>, val skipped: List<SkippedEntry>)

/**
 * Validation for a new entry, however it arrives: typed in, pasted, scanned, or read from an import file.
 *
 * A secret that is not decodable Base32, a period of 0 or an unknown algorithm used to be accepted and then
 * failed every time the card generated a code. Rejecting them up front means an unusable entry is never stored.
 * The web client has the same rules (`entry-validation.ts`), and both are tested against `entry-vectors.json`.
 */
object EntryValidation {

    /** A day. Longer periods are no real TOTP accounts, and huge ones overflow on other clients. */
    private const val MAX_PERIOD = 86400

    /** `\s` is ASCII only here, so the other spaces the web client drops are listed too. */
    private val SECRET_NOISE = Regex("[\\s\\p{Z}\\uFEFF=-]")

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
        require(entry.period in 1..MAX_PERIOD) { "Period must be between 1 and $MAX_PERIOD seconds" }
        val algorithm = entry.algorithm.uppercase()
        require(algorithm in TotpGenerator.SUPPORTED_ALGORITHMS) { "Unsupported algorithm: ${entry.algorithm}" }
        return entry.copy(secret = secret, algorithm = algorithm)
    }

    /**
     * Splits an import into the usable accounts and the ones left out, so that one bad account does not lose the rest.
     * The accounts the parser already left out come first in the skipped ones.
     */
    fun partition(entries: List<VaultEntryPlaintext>, leftOut: List<SkippedEntry> = emptyList()): CheckedImport {
        val valid = mutableListOf<VaultEntryPlaintext>()
        val skipped = leftOut.toMutableList()
        for (entry in entries) {
            try {
                valid.add(validated(entry))
            } catch (e: IllegalArgumentException) {
                skipped.add(SkippedEntry(skippedName(entry.issuer, entry.accountName), e.message ?: "Invalid entry"))
            }
        }
        return CheckedImport(valid, skipped)
    }

    /** How a left-out account is named to the user. */
    fun skippedName(issuer: String, accountName: String): String =
        listOf(issuer, accountName).filter { it.isNotEmpty() }.joinToString(" / ").ifEmpty { "An account" }

    /**
     * An account as a JSON file holds it, not yet validated: what is missing takes its default, and a number that is
     * none is kept as one that [validated] rejects.
     */
    fun fromJson(json: JSONObject): VaultEntryPlaintext = VaultEntryPlaintext(
        issuer = json.text("issuer"),
        accountName = json.text("accountName"),
        secret = json.text("secret"),
        algorithm = json.text("algorithm").ifEmpty { "SHA1" },
        digits = wholeNumber(json, "digits", 6),
        period = wholeNumber(json, "period", 30),
        icon = json.opt("icon") as? String,
    )

    /** The number at [key], also written as text; [fallback] when absent, and -1 when it is no whole number. */
    fun wholeNumber(json: JSONObject, key: String, fallback: Int): Int =
        when (val value = json.opt(key)) {
            null, JSONObject.NULL -> fallback
            is Number -> value.toInt().takeIf { it.toDouble() == value.toDouble() } ?: -1
            is String -> value.takeIf { text -> text.all { it in '0'..'9' } }?.toIntOrNull() ?: -1
            else -> -1
        }

    /**
     * The text at [key], or "" when there is none. Not `optString`: Android's reads a JSON null as the text "null".
     */
    internal fun JSONObject.text(key: String): String = opt(key) as? String ?: ""
}
