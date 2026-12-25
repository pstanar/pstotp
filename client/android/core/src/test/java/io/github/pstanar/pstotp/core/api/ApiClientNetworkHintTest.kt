package io.github.pstanar.pstotp.core.api

import org.junit.Assert.assertEquals
import org.junit.Test
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLHandshakeException

class ApiClientNetworkHintTest {

    private val client = ApiClient("https://192.168.1.10/api")

    @Test
    fun `a failed connection is explained by the hint when there is one`() {
        client.unreachableHint = { url -> "hint for $url" }
        for (e in listOf(SocketTimeoutException(), ConnectException(), UnknownHostException())) {
            assertEquals("hint for https://192.168.1.10/api", client.networkMessage(e))
        }
    }

    @Test
    fun `without a hint the usual message stays`() {
        assertEquals("Server did not respond in time.", client.networkMessage(SocketTimeoutException()))
        client.unreachableHint = { null }
        assertEquals("Could not reach the server.", client.networkMessage(ConnectException()))
    }

    @Test
    fun `a TLS failure means the server was reached, so it is never explained by the hint`() {
        client.unreachableHint = { "hint" }
        assertEquals(
            "Secure connection failed (TLS/certificate issue).",
            client.networkMessage(SSLHandshakeException("bad certificate")),
        )
    }
}
