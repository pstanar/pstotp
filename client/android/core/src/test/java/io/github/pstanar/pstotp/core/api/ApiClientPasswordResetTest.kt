package io.github.pstanar.pstotp.core.api

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.ServerSocket
import kotlin.concurrent.thread

/** An administrator can force a password reset at any time; any request can be the first to hear of it. */
class ApiClientPasswordResetTest {

    /** Answers one request with [status] and a JSON [body]. */
    private fun clientOfServerAnswering(status: Int, body: String): ApiClient {
        val server = ServerSocket(0)
        thread {
            server.use {
                it.accept().use { socket ->
                    val reader = socket.getInputStream().bufferedReader()
                    while (!reader.readLine().isNullOrEmpty()) { /* headers */ }
                    socket.getOutputStream().write(
                        ("HTTP/1.1 $status X\r\nContent-Type: application/json\r\n" +
                            "Content-Length: ${body.length}\r\nConnection: close\r\n\r\n$body").toByteArray(),
                    )
                }
            }
        }
        return ApiClient("http://127.0.0.1:${server.localPort}").apply { setTokens("access", "refresh") }
    }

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
