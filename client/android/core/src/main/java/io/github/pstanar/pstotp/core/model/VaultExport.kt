package io.github.pstanar.pstotp.core.model

import java.util.Base64
import io.github.pstanar.pstotp.core.crypto.AesGcm
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.Hkdf
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom

/**
 * Vault export/import in multiple formats.
 * Matches the web client's import-export.tsx.
 */
object VaultExport {

    private const val ENVELOPE_CONTEXT = "vault-password-envelope-v1"

    /**
     * Export entries as encrypted JSON.
     * Format: { version, format, salt, ciphertext, nonce }
     */
    suspend fun exportEncrypted(entries: List<VaultEntry>, password: String): String {
        val plainJson = entriesToJsonArray(entries).toString().toByteArray(Charsets.UTF_8)

        val salt = KeyDerivation.generateSalt()
        val authKey = Argon2.hash(password, salt)
        val encKey = Hkdf.derive(authKey, ENVELOPE_CONTEXT)
        val encrypted = AesGcm.encrypt(encKey, plainJson)

        // Split nonce from ciphertext+tag
        val nonce = encrypted.copyOfRange(0, 12)
        val ciphertext = encrypted.copyOfRange(12, encrypted.size)

        return JSONObject().apply {
            put("version", 1)
            put("format", "pstotp-export")
            put("salt", Base64.getEncoder().encodeToString(salt))
            put("ciphertext", Base64.getEncoder().encodeToString(ciphertext))
            put("nonce", Base64.getEncoder().encodeToString(nonce))
        }.toString(2)
    }

    /**
     * Export entries as plain JSON (unencrypted).
     */
    fun exportPlain(entries: List<VaultEntry>): String {
        return JSONObject().apply {
            put("version", 1)
            put("format", "pstotp-plain")
            put("entries", entriesToJsonArray(entries))
        }.toString(2)
    }

    /**
     * Export entries as otpauth:// URIs, one per line.
     */
    fun exportOtpauthUris(entries: List<VaultEntry>): String {
        return entries.joinToString("\n") { entry ->
            OtpauthUri.build(entry.toPlaintext())
        }
    }

    /**
     * Import from any supported format. Auto-detects between:
     *   - otpauth:// and otpauth-migration:// (Google Authenticator transfer) links, one per line
     *   - pstotp-plain / pstotp-export (our own JSON)
     *   - Aegis plain JSON
     *   - 2FAS JSON
     *
     * @param parseUri reads one otpauth:// link; tests replace it, as it needs Android's Uri.
     * @return the usable accounts and the ones left out, or NeedsPassword for encrypted files.
     */
    fun importAutoDetect(
        content: String,
        parseUri: (String) -> VaultEntryPlaintext = OtpauthUri::parse,
    ): ImportResult {
        val trimmed = content.trim()

        if (trimmed.startsWith("otpauth://") || trimmed.startsWith("otpauth-migration://")) {
            return parseLinks(trimmed, parseUri)
        }

        // JSON formats — parse once, then dispatch by shape.
        val json = try {
            JSONObject(trimmed)
        } catch (_: Exception) {
            return ImportResult.Error("Unrecognized file format")
        }
        val format = json.optString("format", "")

        if (format == "pstotp-export" && json.has("ciphertext")) {
            return ImportResult.NeedsPassword
        }

        if (format == "pstotp-plain" && json.has("entries")) {
            return checked(jsonArrayToPlaintexts(json.getJSONArray("entries")))
        }

        val skipped = mutableListOf<SkippedEntry>()
        val thirdParty = ExternalImports.tryParseAegis(json, skipped) ?: ExternalImports.tryParse2Fas(json, skipped)
        return thirdParty?.let { checked(it, skipped) } ?: ImportResult.Error("Unrecognized file format")
    }

    /**
     * Reads links, one per line. A line that can't be used is reported by its number (blank lines are not counted),
     * and the rest are still read.
     */
    private fun parseLinks(content: String, parseUri: (String) -> VaultEntryPlaintext): ImportResult {
        val parsed = mutableListOf<VaultEntryPlaintext>()
        val skipped = mutableListOf<SkippedEntry>()
        val lines = content.lines().map { it.trim() }.filter { it.isNotEmpty() }
        lines.forEachIndexed { index, line ->
            fun reject(reason: String) {
                skipped.add(SkippedEntry("Link ${index + 1}", reason))
            }
            when {
                line.startsWith("otpauth-migration://") -> {
                    val found = try {
                        ExternalImports.tryParseGoogleAuthMigration(line, skipped)
                    } catch (_: Exception) {
                        null
                    }
                    if (found != null) parsed.addAll(found) else reject("Damaged Google Authenticator link")
                }
                line.startsWith("otpauth://") -> try {
                    parsed.add(parseUri(line))
                } catch (e: IllegalArgumentException) {
                    reject(e.message ?: "Invalid URI")
                }
                else -> reject("Not an otpauth link")
            }
        }
        return checked(parsed, skipped)
    }

    /**
     * Import encrypted export file with password.
     */
    suspend fun importEncrypted(content: String, password: String): ImportResult {
        val json = JSONObject(content)
        val salt = Base64.getDecoder().decode(json.getString("salt"))
        val ciphertext = Base64.getDecoder().decode(json.getString("ciphertext"))
        val nonce = Base64.getDecoder().decode(json.getString("nonce"))

        val authKey = Argon2.hash(password, salt)
        val encKey = Hkdf.derive(authKey, ENVELOPE_CONTEXT)

        // Reconstruct payload: nonce || ciphertext+tag
        val payload = nonce + ciphertext
        val plainJson = AesGcm.decrypt(encKey, payload)

        val arr = JSONArray(String(plainJson, Charsets.UTF_8))
        return checked(jsonArrayToPlaintexts(arr))
    }

    private fun checked(entries: List<VaultEntryPlaintext>, leftOut: List<SkippedEntry> = emptyList()): ImportResult {
        val result = EntryValidation.partition(entries, leftOut)
        return if (result.valid.isEmpty() && result.skipped.isEmpty()) ImportResult.Error("No accounts found in the file")
        else ImportResult.Success(result.valid, result.skipped)
    }

    sealed class ImportResult {
        data class Success(
            val entries: List<VaultEntryPlaintext>,
            val skipped: List<SkippedEntry> = emptyList(),
        ) : ImportResult()
        data object NeedsPassword : ImportResult()
        data class Error(val message: String) : ImportResult()
    }

    private fun entriesToJsonArray(entries: List<VaultEntry>): JSONArray {
        val arr = JSONArray()
        for (e in entries) {
            arr.put(JSONObject().apply {
                put("issuer", e.issuer)
                put("accountName", e.accountName)
                put("secret", e.secret)
                put("algorithm", e.algorithm)
                put("digits", e.digits)
                put("period", e.period)
                if (e.icon != null) put("icon", e.icon)
            })
        }
        return arr
    }

    private fun jsonArrayToPlaintexts(arr: JSONArray): List<VaultEntryPlaintext> =
        (0 until arr.length()).map { EntryValidation.fromJson(arr.optJSONObject(it) ?: JSONObject()) }
}
