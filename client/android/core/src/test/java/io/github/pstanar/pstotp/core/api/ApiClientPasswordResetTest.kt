package io.github.pstanar.pstotp.core.api

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** An administrator can force a password reset at any time; any request can be the first to hear of it. */
class ApiClientPasswordResetTest {

    private fun refused(client: ApiClient): ApiException =
        assertThrows(ApiException::class.java) { runBlocking { client.get("/vault") { } } }

    @Test
    fun `the refusal of a forced reset is noticed`() {
        val client = clientOfServerAnswering(403, """{"error":"Password reset required"}""")

        assertEquals("Password reset required", refused(client).message)
        assertTrue(client.passwordResetRequired.value)
    }

    @Test
    fun `no other refusal is taken for one`() {
        val client = clientOfServerAnswering(403, """{"error":"Account is disabled"}""")

        refused(client)

        assertFalse(client.passwordResetRequired.value)
    }

    @Test
    fun `it ends with the session it belongs to`() {
        val client = ApiClient("https://a.example/api").apply { requirePasswordReset() }

        client.clearTokens()

        assertFalse(client.passwordResetRequired.value)
    }
}
