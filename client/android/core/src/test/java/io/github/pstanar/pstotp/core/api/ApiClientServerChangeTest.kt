package io.github.pstanar.pstotp.core.api

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/** Tokens belong to the server that issued them. */
class ApiClientServerChangeTest {

    private val client = ApiClient("https://a.example/api").apply { setTokens("access", "refresh") }

    @Test
    fun `the tokens of one server are never kept for another`() {
        client.baseUrl = "https://b.example/api"

        assertFalse(client.hasTokens())
        assertNull(client.accessToken)
        assertNull(client.refreshToken)
    }

    @Test
    fun `setting the same server again keeps the session`() {
        client.baseUrl = "https://a.example/api"

        assertEquals("access", client.accessToken)
        assertEquals("refresh", client.refreshToken)
    }
}
