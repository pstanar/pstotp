package io.github.pstanar.pstotp.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class PendingRecoveryTest {

    private val pending = PendingRecovery(
        sessionId = "5d0c6d8e-1111-4222-8333-444455556666",
        serverUrl = "https://totp.example.com/api",
        email = "alice@example.com",
        releaseEarliestAt = "2026-12-01T10:00:00Z",
    )

    // --- saving and loading ---

    @Test
    fun `a saved recovery loads back the same`() {
        assertEquals(pending, PendingRecovery.fromJson(pending.toJson()))
    }

    @Test
    fun `a recovery whose release time is not known yet round-trips`() {
        val early = pending.copy(releaseEarliestAt = null)

        assertEquals(early, PendingRecovery.fromJson(early.toJson()))
    }

    @Test
    fun `nothing secret is saved`() {
        val json = pending.toJson().lowercase()

        assertFalse(json.contains("password"))
        assertFalse(json.contains("recoverycode"))
    }

    @Test
    fun `anything that is not a complete saved recovery loads as nothing, never as a crash`() {
        assertNull(PendingRecovery.fromJson(null))
        assertNull(PendingRecovery.fromJson(""))
        assertNull(PendingRecovery.fromJson("   "))
        assertNull(PendingRecovery.fromJson("not json"))
        assertNull(PendingRecovery.fromJson("{}"))
        assertNull(PendingRecovery.fromJson("""{"sessionId":"x","serverUrl":"https://a"}"""))   // no email
        assertNull(PendingRecovery.fromJson("[1,2,3]"))
    }

    // --- the hold period ---

    @Test
    fun `the hold is over from the release time on`() {
        assertFalse(pending.isReleased(Instant.parse("2026-12-01T09:59:59Z")))
        assertTrue(pending.isReleased(Instant.parse("2026-12-01T10:00:00Z")))
        assertTrue(pending.isReleased(Instant.parse("2026-12-02T00:00:00Z")))
    }

    @Test
    fun `an unknown or unreadable release time is never reported as over`() {
        // The caller then simply asks the server.
        assertFalse(pending.copy(releaseEarliestAt = null).isReleased(Instant.parse("2030-01-01T00:00:00Z")))
        assertFalse(pending.copy(releaseEarliestAt = "tomorrow").isReleased(Instant.parse("2030-01-01T00:00:00Z")))
    }

    // --- which server ---

    @Test
    fun `a recovery belongs to its own server however the address is written`() {
        assertTrue(pending.isFor("https://totp.example.com/api"))
        assertTrue(pending.isFor("https://totp.example.com/api/"))
        assertTrue(pending.isFor("  HTTPS://TOTP.EXAMPLE.COM/API  "))
    }

    @Test
    fun `a recovery does not belong to another server`() {
        assertFalse(pending.isFor("https://other.example.com/api"))
        assertFalse(pending.isFor(""))
    }
}
