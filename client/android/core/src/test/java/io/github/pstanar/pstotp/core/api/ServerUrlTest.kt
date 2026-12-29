package io.github.pstanar.pstotp.core.api

import org.junit.Assert.assertEquals
import org.junit.Test

class ServerUrlTest {

    @Test
    fun `api is added to a bare server address`() {
        assertEquals("https://totp.example.com/api", serverUrlFrom("https://totp.example.com"))
        assertEquals("https://totp.example.com/api", serverUrlFrom("https://totp.example.com/"))
        assertEquals("http://10.0.2.2:5000/api", serverUrlFrom("http://10.0.2.2:5000"))
    }

    @Test
    fun `api is added after a base path`() {
        assertEquals("https://example.com/totp/api", serverUrlFrom("https://example.com/totp/"))
    }

    @Test
    fun `an address that has it is left as it is`() {
        assertEquals("https://totp.example.com/api", serverUrlFrom(" https://totp.example.com/api/ "))
        assertEquals("https://totp.example.com/API", serverUrlFrom("https://totp.example.com/API"))
    }

    @Test
    fun `a host called api still needs the path`() {
        assertEquals("https://api/api", serverUrlFrom("https://api"))
    }

    @Test
    fun `https is assumed without a scheme`() {
        assertEquals("https://totp.example.com/api", serverUrlFrom("totp.example.com"))
        assertEquals("https://192.168.1.5:5000/api", serverUrlFrom("192.168.1.5:5000/api"))
    }

    @Test
    fun `without a host there is no address`() {
        assertEquals("", serverUrlFrom("  "))
        assertEquals("", serverUrlFrom("/"))
        assertEquals("", serverUrlFrom("https://"))
    }
}
