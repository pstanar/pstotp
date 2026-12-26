package io.github.pstanar.pstotp.core.model

import org.json.JSONObject
import java.time.Instant

/**
 * An account recovery that has been started and is waiting out the server's hold period (24 h by default, and there
 * are 48 h after it to finish). It is saved so that leaving the screen, rotating the device or losing the process does
 * not lose the session: the server refuses a second redeem while one is active, so without it the user could
 * neither resume nor start again until it expired.
 *
 * It holds nothing secret: the password is asked for again when the recovery is completed.
 */
data class PendingRecovery(
    val sessionId: String,
    val serverUrl: String,
    val email: String,
    /** When the server will release the recovery material, as it reported it (ISO 8601); null until known. */
    val releaseEarliestAt: String? = null,
) {
    fun toJson(): String = JSONObject()
        .put("sessionId", sessionId)
        .put("serverUrl", serverUrl)
        .put("email", email)
        .also { if (releaseEarliestAt != null) it.put("releaseEarliestAt", releaseEarliestAt) }
        .toString()

    /** The release time, or null when it is unknown or not a time this app can read. */
    fun releaseInstant(): Instant? = releaseEarliestAt?.let { runCatching { Instant.parse(it) }.getOrNull() }

    /** Whether the hold period is over at [now]. False when the release time is unknown: ask the server. */
    fun isReleased(now: Instant): Boolean = releaseInstant()?.let { !now.isBefore(it) } ?: false

    /** Whether this recovery belongs to [otherServerUrl] (trailing slashes and case do not matter). */
    fun isFor(otherServerUrl: String): Boolean = normalize(serverUrl) == normalize(otherServerUrl)

    companion object {
        /** Parses a saved value; null for anything that is not a complete saved recovery (never throws). */
        fun fromJson(json: String?): PendingRecovery? {
            if (json.isNullOrBlank()) return null
            return try {
                val obj = JSONObject(json)
                val sessionId = obj.optString("sessionId")
                val serverUrl = obj.optString("serverUrl")
                val email = obj.optString("email")
                if (sessionId.isEmpty() || serverUrl.isEmpty() || email.isEmpty()) return null
                PendingRecovery(
                    sessionId, serverUrl, email,
                    releaseEarliestAt = obj.optString("releaseEarliestAt").ifEmpty { null },
                )
            } catch (_: Exception) {
                null
            }
        }

        private fun normalize(url: String) = url.trim().trimEnd('/').lowercase()
    }
}
