package io.github.pstanar.pstotp.core.model

import io.github.pstanar.pstotp.core.crypto.Base32
import io.github.pstanar.pstotp.core.model.EntryValidation.text
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.util.Base64

/**
 * Parsers for third-party TOTP export formats, to make migration from
 * common authenticators frictionless:
 *   - Google Authenticator (otpauth-migration:// URIs, protobuf payload)
 *   - Aegis (plain / unencrypted JSON only — encrypted Aegis vaults use
 *     scrypt + password slots that we don't want to reimplement)
 *   - 2FAS (plain JSON export)
 *
 * Each `tryParseX` returns null when the content doesn't look like the
 * given format, so auto-detect can just probe them in turn without
 * throwing. Accounts that are not TOTP would give wrong codes, so they are
 * left out and added to `skipped`.
 */
internal object ExternalImports {

    /** Read a JSON field only when it's actually a non-empty string. */
    private fun JSONObject.optStringField(key: String): String? =
        (opt(key) as? String)?.takeIf { it.isNotEmpty() }

    /**
     * Build a data-URL from an embedded import icon. Aegis stores raw base64
     * bytes plus an `icon_mime`; 2FAS custom images, when present, arrive as
     * a base64 string. Returns null for anything that isn't usable image data
     * (e.g. 2FAS brand-id references, which are JSON objects). The import flow
     * re-decodes and resizes this to a normalised 64×64 PNG.
     */
    private fun embeddedIconDataUrl(icon: String?, mime: String?): String? {
        if (icon.isNullOrEmpty()) return null
        if (icon.startsWith("data:")) return icon
        val mimeType = if (!mime.isNullOrEmpty()) mime else "image/png"
        return "data:$mimeType;base64,$icon"
    }

    /** The `algorithm` numbers of a Google Authenticator export; 0 means unset. */
    private val MIGRATION_ALGORITHMS = listOf("SHA1", "SHA1", "SHA256", "SHA512", "MD5")
    private const val MIGRATION_HOTP = 1
    private const val MIGRATION_TOTP = 2

    private fun unsupportedType(issuer: String, accountName: String, type: String) =
        SkippedEntry(EntryValidation.skippedName(issuer, accountName), "$type accounts are not supported")

    // --- Google Authenticator ---------------------------------------------

    /**
     * Parses an otpauth-migration:// URI (the "Transfer accounts" QR code
     * Google Authenticator emits). One URI typically contains multiple
     * accounts packed into a base64 protobuf payload.
     */
    fun tryParseGoogleAuthMigration(
        content: String,
        skipped: MutableList<SkippedEntry> = mutableListOf(),
    ): List<VaultEntryPlaintext>? {
        val line = content.trim()
        if (!line.startsWith("otpauth-migration://")) return null

        val query = URI(line).rawQuery ?: return null
        val dataParam = query.split('&')
            .firstOrNull { it.startsWith("data=") }
            ?.removePrefix("data=")
            ?: return null

        // The Google export encodes data with standard base64 but often URL-encodes the padding characters. Only
        // the %XX escapes are decoded: URLDecoder would also turn a literal "+" (a valid base64 digit) into a
        // space, which breaks a hand-edited or re-encoded URI.
        // The overload that takes a Charset needs Android 13.
        val b64 = URLDecoder.decode(dataParam.replace("+", "%2B"), "UTF-8")
        val payload = Base64.getDecoder().decode(b64)
        return parseMigrationPayload(payload, skipped)
    }

    private fun parseMigrationPayload(
        bytes: ByteArray,
        skipped: MutableList<SkippedEntry>,
    ): List<VaultEntryPlaintext> {
        val r = ProtoReader(bytes)
        val out = mutableListOf<VaultEntryPlaintext>()
        while (!r.eof()) {
            val (field, wire) = r.readTag()
            if (field == 1 && wire == WireType.LEN) {
                val inner = r.readLengthDelimited()
                parseOtpParameters(inner, skipped)?.let(out::add)
            } else {
                r.skipField(wire)
            }
        }
        return out
    }

    private fun parseOtpParameters(bytes: ByteArray, skipped: MutableList<SkippedEntry>): VaultEntryPlaintext? {
        val r = ProtoReader(bytes)
        var secret = ByteArray(0)
        var name = ""
        var issuer = ""
        var algo = 1
        var digits = 1
        var type = MIGRATION_TOTP
        while (!r.eof()) {
            val (field, wire) = r.readTag()
            when (field) {
                1 -> secret = r.readLengthDelimited()
                2 -> name = String(r.readLengthDelimited(), Charsets.UTF_8)
                3 -> issuer = String(r.readLengthDelimited(), Charsets.UTF_8)
                4 -> algo = r.readVarint().toInt()
                5 -> digits = r.readVarint().toInt()
                6 -> type = r.readVarint().toInt()
                else -> r.skipField(wire)
            }
        }
        val (resolvedIssuer, resolvedAccount) = resolveIssuerAndAccount(issuer, name)
        if (type != MIGRATION_TOTP) {
            val typeName = if (type == MIGRATION_HOTP) "HOTP" else "Non-TOTP"
            skipped.add(unsupportedType(resolvedIssuer, resolvedAccount, typeName))
            return null
        }
        // An algorithm with no name here is left for validation to reject.
        val algorithmName = MIGRATION_ALGORITHMS.getOrNull(algo) ?: "number $algo"
        val digitCount = if (digits == 2) 8 else 6
        return VaultEntryPlaintext(
            issuer = resolvedIssuer.ifBlank { "Unknown" },
            accountName = resolvedAccount.ifBlank { resolvedIssuer.ifBlank { "Account" } },
            secret = Base32.encode(secret),
            algorithm = algorithmName,
            digits = digitCount,
            period = 30,
            icon = null,
        )
    }

    /**
     * Google Authenticator is inconsistent about what it puts in the `name`
     * field when `issuer` is also populated: sometimes just the account,
     * sometimes "Issuer:account" duplicated. Rule here:
     *   - no colon in name                 → use name as-is
     *   - issuer blank + colon in name     → split "Issuer:account"
     *   - issuer matches prefix before ':' → strip the redundant prefix
     *   - otherwise                        → the colon is part of the
     *                                        account itself, leave name alone
     */
    private fun resolveIssuerAndAccount(issuer: String, name: String): Pair<String, String> {
        val colonIndex = name.indexOf(':')
        if (colonIndex < 0) return issuer to name
        val before = name.substring(0, colonIndex).trim()
        val after = name.substring(colonIndex + 1).trim()
        return when {
            issuer.isBlank() -> before to after
            before.equals(issuer, ignoreCase = true) -> issuer to after
            else -> issuer to name
        }
    }

    // --- Aegis -----------------------------------------------------------

    /**
     * Plain (unencrypted) Aegis export:
     *   { "version":1, "header":{"slots":null,...}, "db":{"entries":[...]}}
     * Returns null if the shape doesn't match.
     */
    fun tryParseAegis(
        json: JSONObject,
        skipped: MutableList<SkippedEntry> = mutableListOf(),
    ): List<VaultEntryPlaintext>? {
        val db = json.optJSONObject("db") ?: return null
        val entries = db.optJSONArray("entries") ?: return null
        // Only claim the format if the top-level "header" is present too —
        // otherwise a different exporter happens to have db.entries.
        if (!json.has("header")) return null
        val out = mutableListOf<VaultEntryPlaintext>()
        val before = skipped.size
        for (i in 0 until entries.length()) {
            val e = entries.optJSONObject(i) ?: continue
            val type = e.opt("type") as? String
            if (type != "totp") {
                if (type != null) {
                    skipped.add(unsupportedType(e.text("issuer"), e.text("name"), type.uppercase()))
                }
                continue
            }
            val info = e.optJSONObject("info") ?: JSONObject()
            out.add(
                VaultEntryPlaintext(
                    issuer = e.text("issuer").ifEmpty { "Unknown" },
                    accountName = e.text("name").ifEmpty { "Account" },
                    // Without a secret the account is still returned, so that validation reports it.
                    secret = info.text("secret").uppercase(),
                    algorithm = info.text("algo").ifEmpty { "SHA1" }.uppercase(),
                    digits = EntryValidation.wholeNumber(info, "digits", 6),
                    period = EntryValidation.wholeNumber(info, "period", 30),
                    icon = embeddedIconDataUrl(e.optStringField("icon"), e.optStringField("icon_mime")),
                ),
            )
        }
        return out.takeIf { it.isNotEmpty() || skipped.size > before }
    }

    // --- 2FAS ------------------------------------------------------------

    fun tryParse2Fas(
        json: JSONObject,
        skipped: MutableList<SkippedEntry> = mutableListOf(),
    ): List<VaultEntryPlaintext>? {
        val services = json.optJSONArray("services") ?: return null
        // `schemaVersion` is the 2FAS-specific anchor — avoids claiming any
        // JSON that happens to have a `services` array.
        if (!json.has("schemaVersion")) return null
        val out = mutableListOf<VaultEntryPlaintext>()
        val before = skipped.size
        for (i in 0 until services.length()) {
            val svc = services.optJSONObject(i) ?: continue
            val otp = svc.optJSONObject("otp") ?: JSONObject()
            val issuer = otp.text("issuer").ifEmpty { svc.text("name") }.ifEmpty { "Unknown" }
            // Older exports have no tokenType; those are all TOTP.
            val tokenType = otp.text("tokenType").ifEmpty { "TOTP" }.uppercase()
            if (tokenType != "TOTP") {
                skipped.add(unsupportedType(issuer, otp.text("account"), tokenType))
                continue
            }
            out.add(
                VaultEntryPlaintext(
                    issuer = issuer,
                    accountName = otp.text("account").ifEmpty { svc.text("name") }.ifEmpty { issuer },
                    // Without a secret the account is still returned, so that validation reports it.
                    secret = svc.text("secret").uppercase(),
                    algorithm = otp.text("algorithm").ifEmpty { "SHA1" }.uppercase(),
                    digits = EntryValidation.wholeNumber(otp, "digits", 6),
                    period = EntryValidation.wholeNumber(otp, "period", 30),
                    // 2FAS icons are usually brand-id references (objects we
                    // can't resolve to bytes); only a rare embedded custom
                    // image string yields a data URL here.
                    icon = embeddedIconDataUrl(svc.optStringField("icon"), null),
                ),
            )
        }
        return out.takeIf { it.isNotEmpty() || skipped.size > before }
    }

    // --- Minimal protobuf reader -----------------------------------------

    private object WireType {
        const val VARINT = 0
        const val LEN = 2
    }

    private class ProtoReader(private val buf: ByteArray) {
        private var pos: Int = 0
        fun eof() = pos >= buf.size

        fun readTag(): Pair<Int, Int> {
            val tag = readVarint().toInt()
            return (tag ushr 3) to (tag and 0x7)
        }

        fun readVarint(): Long {
            var result = 0L
            var shift = 0
            while (true) {
                if (pos >= buf.size) throw IllegalArgumentException("truncated varint")
                val b = buf[pos++].toInt() and 0xff
                result = result or ((b.toLong() and 0x7fL) shl shift)
                if (b and 0x80 == 0) return result
                shift += 7
                if (shift > 63) throw IllegalArgumentException("varint too long")
            }
        }

        fun readLengthDelimited(): ByteArray {
            val len = readVarint().toInt()
            if (len < 0 || pos + len > buf.size) throw IllegalArgumentException("bad length-delimited")
            val out = buf.copyOfRange(pos, pos + len)
            pos += len
            return out
        }

        fun skipField(wire: Int) {
            when (wire) {
                WireType.VARINT -> readVarint()
                1 -> skipBytes(8)        // fixed64
                WireType.LEN -> readLengthDelimited()
                5 -> skipBytes(4)        // fixed32
                else -> throw IllegalArgumentException("unsupported wire type $wire")
            }
        }

        private fun skipBytes(n: Int) {
            if (pos + n > buf.size) throw IllegalArgumentException("truncated fixed-width field")
            pos += n
        }
    }
}
