package io.github.pstanar.pstotp.core.api

/**
 * The API's base URL from what the user typed: the server's address, with or without a scheme and the `/api` path.
 *
 * @return empty if no address was typed
 */
fun serverUrlFrom(typed: String): String {
    val text = typed.trim()
    val scheme = if ("://" in text) text.substringBefore("://") else "https"
    // Kept apart from the scheme: in "https://api" the "/api" is the host.
    val address = text.substringAfter("://").trimEnd('/')
    return when {
        address.isEmpty() -> ""
        address.endsWith("/api", ignoreCase = true) -> "$scheme://$address"
        else -> "$scheme://$address/api"
    }
}
