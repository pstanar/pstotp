package io.github.pstanar.pstotp.core.model

import android.net.Uri

/**
 * Parse and build otpauth:// URIs (RFC for TOTP provisioning).
 * Format: otpauth://totp/[Issuer:]Account?secret=X&issuer=X&algorithm=SHA1&digits=6&period=30
 */
object OtpauthUri {

    /**
     * Parse an otpauth:// URI into a VaultEntryPlaintext.
     * @throws IllegalArgumentException if the URI is invalid
     */
    fun parse(uriString: String): VaultEntryPlaintext {
        val uri = Uri.parse(uriString)
        val (rawIssuer, rawAccount) = splitLabel(uri.path?.removePrefix("/") ?: "")
        return fromParts(
            scheme = uri.scheme,
            host = uri.host,
            secret = uri.getQueryParameter("secret"),
            pathIssuer = rawIssuer?.let { Uri.decode(it) },
            accountName = Uri.decode(rawAccount),
            issuerParam = uri.getQueryParameter("issuer"),
            algorithmParam = uri.getQueryParameter("algorithm"),
            digitsParam = uri.getQueryParameter("digits"),
            periodParam = uri.getQueryParameter("period"),
        )
    }

    /**
     * Splits a label path (without its leading slash) into the issuer before the first colon, if any, and the
     * rest. Pure string work: [parse] decodes each side afterwards.
     */
    internal fun splitLabel(path: String): Pair<String?, String> {
        val colon = path.indexOf(':')
        return if (colon < 0) null to path else path.substring(0, colon) to path.substring(colon + 1)
    }

    /**
     * The rules for an otpauth URI once Android's [Uri] has taken it apart: only TOTP, a secret is required, the
     * `issuer` query parameter beats the one in the label, and the algorithm, digits, period and secret are
     * checked by [EntryValidation]. Kept free of [Uri] so that the rules can be unit tested on the JVM.
     *
     * @throws IllegalArgumentException if the URI is not an acceptable TOTP account
     */
    internal fun fromParts(
        scheme: String?,
        host: String?,
        secret: String?,
        pathIssuer: String?,
        accountName: String,
        issuerParam: String?,
        algorithmParam: String?,
        digitsParam: String?,
        periodParam: String?,
    ): VaultEntryPlaintext {
        require(scheme == "otpauth") { "Not an otpauth URI" }
        require(host == "totp") { "Only TOTP is supported (not HOTP)" }
        requireNotNull(secret) { "Missing secret parameter" }

        // The query parameter issuer takes precedence over the one in the label.
        val issuer = issuerParam ?: pathIssuer ?: ""

        val digits = EntryValidation.parseWholeNumber(digitsParam, 6, "Digits")
        val period = EntryValidation.parseWholeNumber(periodParam, 30, "Period")

        // The ranges, the algorithm and the Base32 secret are all checked here, in one place.
        return EntryValidation.validated(
            VaultEntryPlaintext(
                issuer = issuer,
                accountName = accountName,
                secret = secret,
                algorithm = algorithmParam ?: "SHA1",
                digits = digits,
                period = period,
            ),
        )
    }

    /**
     * Build an otpauth:// URI from a vault entry.
     */
    fun build(entry: VaultEntryPlaintext): String {
        val label = Uri.encode(entry.accountName)

        // Build manually to avoid double-encoding from appendPath
        val params = mutableListOf("secret=${Uri.encode(entry.secret)}")
        if (entry.issuer.isNotEmpty()) params.add("issuer=${Uri.encode(entry.issuer)}")
        params.add("algorithm=${entry.algorithm}")
        params.add("digits=${entry.digits}")
        params.add("period=${entry.period}")

        return "otpauth://totp/$label?${params.joinToString("&")}"
    }
}
