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
        return fromParts(
            scheme = uri.scheme,
            host = uri.host,
            secret = uri.getQueryParameter("secret"),
            // `uri.path` is already percent-decoded, so the label must not be decoded again.
            label = uri.path?.removePrefix("/") ?: "",
            issuerParam = uri.getQueryParameter("issuer"),
            algorithmParam = uri.getQueryParameter("algorithm"),
            digitsParam = uri.getQueryParameter("digits"),
            periodParam = uri.getQueryParameter("period"),
        )
    }

    /**
     * The rules for an otpauth URI once Android's [Uri] has taken it apart: only TOTP, a secret is required, the
     * label is split by [resolveLabel], and the algorithm, digits, period and secret are checked by
     * [EntryValidation]. Kept free of [Uri] so that the rules can be unit tested on the JVM.
     *
     * @param label the decoded path of the URI, without its leading slash
     * @throws IllegalArgumentException if the URI is not an acceptable TOTP account
     */
    internal fun fromParts(
        scheme: String?,
        host: String?,
        secret: String?,
        label: String,
        issuerParam: String?,
        algorithmParam: String?,
        digitsParam: String?,
        periodParam: String?,
    ): VaultEntryPlaintext {
        require(scheme == "otpauth") { "Not an otpauth URI" }
        require(host == "totp") { "Only TOTP is supported (not HOTP)" }
        requireNotNull(secret) { "Missing secret parameter" }

        val (issuer, accountName) = resolveLabel(label, issuerParam)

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
     * Split a decoded otpauth label into (issuer, accountName).
     *
     * - `issuer` query param present: it is the issuer, and the label is the account name — except
     *   a redundant `<issuer>:` prefix (case-insensitive), which is stripped. A colon that belongs
     *   to the account name itself ("bob: work") therefore survives.
     * - no `issuer` param: the first colon separates "Issuer:Account".
     *
     * Kept identical to the web (`resolveOtpauthLabel`) and iOS implementations. Pure and free of
     * android.net.Uri so it can be unit-tested on the JVM.
     */
    internal fun resolveLabel(label: String, queryIssuer: String?): Pair<String, String> {
        val colon = label.indexOf(':')
        if (!queryIssuer.isNullOrBlank()) {
            if (colon >= 0 && label.substring(0, colon).trim().equals(queryIssuer.trim(), ignoreCase = true)) {
                return queryIssuer to label.substring(colon + 1).trim()
            }
            return queryIssuer to label
        }
        if (colon < 0) return "" to label
        return label.substring(0, colon).trim() to label.substring(colon + 1).trim()
    }

    /**
     * Build an otpauth:// URI from a vault entry.
     */
    fun build(entry: VaultEntryPlaintext): String {
        val label = Uri.encode(labelFor(entry.issuer, entry.accountName))

        // Build manually to avoid double-encoding from appendPath
        val params = mutableListOf("secret=${Uri.encode(entry.secret)}")
        if (entry.issuer.isNotEmpty()) params.add("issuer=${Uri.encode(entry.issuer)}")
        params.add("algorithm=${entry.algorithm}")
        params.add("digits=${entry.digits}")
        params.add("period=${entry.period}")

        return "otpauth://totp/$label?${params.joinToString("&")}"
    }

    /**
     * The label to write for an account. Normally just the account name (the issuer travels in the `issuer`
     * parameter). An account that has no issuer but contains a colon would be split on read ("a:b" read back as
     * issuer "a", account "b"), so it is written with an empty issuer in front: ":a:b", which every reader splits
     * back into an empty issuer and "a:b".
     */
    internal fun labelFor(issuer: String, accountName: String): String =
        if (issuer.isEmpty() && accountName.contains(':')) ":$accountName" else accountName
}
