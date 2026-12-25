package io.github.pstanar.pstotp.core.util

import io.github.pstanar.pstotp.core.util.LocalNetwork.Subnet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.UnknownHostException

class LocalNetworkTest {

    private fun ip(literal: String): InetAddress = InetAddress.getByName(literal)

    private fun isLocal(literal: String, vararg subnets: Subnet) =
        LocalNetwork.isLocalAddress(ip(literal), subnets.toList())

    @Test
    fun `private, shared and link-local addresses are local`() {
        for (address in listOf(
            "10.0.2.2", "172.16.0.1", "172.31.255.254", "192.168.1.10", "169.254.3.4",
            "100.64.0.1", "100.127.255.254", "fe80::1", "fd12:3456::1",
        )) {
            assertTrue(address, isLocal(address))
        }
    }

    @Test
    fun `public addresses just outside those ranges are not local`() {
        for (address in listOf(
            "8.8.8.8", "11.0.0.1", "172.15.0.1", "172.32.0.1", "192.169.0.1", "100.63.255.255", "100.128.0.1",
            "2001:4860:4860::8888",
        )) {
            assertFalse(address, isLocal(address))
        }
    }

    @Test
    fun `loopback is not the local network`() {
        assertFalse(isLocal("127.0.0.1"))
        assertFalse(isLocal("::1"))
        assertFalse(isLocal("127.0.0.1", Subnet(ip("127.0.0.1"), 8)))
    }

    @Test
    fun `a public address in the device's own subnet is local`() {
        val home = Subnet(ip("2001:db8:1:2::50"), 64)
        assertTrue(isLocal("2001:db8:1:2::9", home))
        assertFalse(isLocal("2001:db8:1:3::9", home))

        val odd = Subnet(ip("203.0.113.130"), 25)
        assertTrue(isLocal("203.0.113.200", odd))
        assertFalse(isLocal("203.0.113.5", odd))
        assertFalse("other address family", isLocal("2001:db8::1", odd))
    }

    @Test
    fun `the host comes from the server URL`() {
        assertEquals("192.168.1.10", LocalNetwork.hostOf("https://192.168.1.10:5001/api"))
        assertEquals("nas.local", LocalNetwork.hostOf(" https://nas.local/api "))
        assertEquals("fe80::1", LocalNetwork.hostOf("https://[fe80::1]:5001/api"))
        assertNull(LocalNetwork.hostOf("not a url"))
        assertNull(LocalNetwork.hostOf(""))
    }

    @Test
    fun `a server is local when any of its addresses is`() {
        val resolve = { _: String -> listOf(ip("8.8.8.8"), ip("192.168.1.10")) }
        assertTrue(LocalNetwork.isLocalServer("https://totp.example.com/api", emptyList(), resolve))
        assertFalse(LocalNetwork.isLocalServer("https://totp.example.com/api", emptyList()) { listOf(ip("8.8.8.8")) })
    }

    @Test
    fun `a dot-local name is local without a lookup, which Android refuses too`() {
        val noLookup = { _: String -> throw AssertionError("looked up") }
        assertTrue(LocalNetwork.isLocalServer("https://NAS.local/api", emptyList(), noLookup))
        assertTrue(LocalNetwork.isLocalServer("https://nas.local./api", emptyList(), noLookup))
    }

    @Test
    fun `a name that cannot be resolved is not taken for local`() {
        val fails = { _: String -> throw UnknownHostException() }
        assertFalse(LocalNetwork.isLocalServer("https://typo.example.com/api", emptyList(), fails))
        assertFalse(LocalNetwork.isLocalServer("nonsense", emptyList(), fails))
    }
}
