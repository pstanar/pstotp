package io.github.pstanar.pstotp.core.api

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** A wrong address, or a Wi-Fi sign-in page, can answer a request with a web page. */
class ApiClientNotJsonTest {

    @Test
    fun `a web page in place of an answer is explained`() {
        val client = clientOfServerAnswering(200, "<!doctype html><html></html>", "text/html")

        val e = assertThrows(NetworkException::class.java) { runBlocking { client.get("/vault") { } } }

        assertEquals("This doesn't look like a PsTotp server. Check the server URL.", e.message)
    }
}
