package io.github.pstanar.pstotp.core.util

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * Whether a server is on the local network, which Android 17 only lets an app reach with a permission.
 *
 * Android doesn't publish its exact rule, so this leans towards "local": the cost of being wrong is one needless
 * question, while the other way round the connection times out without a word.
 */
object LocalNetwork {

    /** An address of this device with its prefix length. */
    class Subnet(val address: InetAddress, val prefixLength: Int) {
        fun contains(other: InetAddress): Boolean {
            val own = address.address
            val bytes = other.address
            if (own.size != bytes.size) return false
            return (0 until prefixLength).all { bit ->
                val mask = 0x80 shr (bit % 8)
                (own[bit / 8].toInt() and mask) == (bytes[bit / 8].toInt() and mask)
            }
        }
    }

    internal fun hostOf(serverUrl: String): String? =
        serverUrl.trim().toHttpUrlOrNull()?.host

    /** Looks the name up, so call it off the main thread. */
    fun isLocalServer(
        serverUrl: String,
        subnets: List<Subnet> = deviceSubnets(),
        resolve: (String) -> List<InetAddress> = { InetAddress.getAllByName(it).toList() },
    ): Boolean {
        val host = hostOf(serverUrl) ?: return false
        // Resolved by multicast on the local network, so the lookup itself needs the permission.
        if (host.removeSuffix(".").endsWith(".local", ignoreCase = true)) return true
        val addresses = runCatching { resolve(host) }.getOrDefault(emptyList())
        return addresses.any { isLocalAddress(it, subnets) }
    }

    internal fun isLocalAddress(address: InetAddress, subnets: List<Subnet>): Boolean {
        if (address.isLoopbackAddress) return false
        return address.isSiteLocalAddress || address.isLinkLocalAddress ||
            isSharedOrUniqueLocal(address) || subnets.any { it.contains(address) }
    }

    /** 100.64.0.0/10 and fc00::/7, which InetAddress has no test for. */
    private fun isSharedOrUniqueLocal(address: InetAddress): Boolean {
        val bytes = address.address.map { it.toInt() and 0xff }
        return if (address is Inet4Address) bytes[0] == 100 && bytes[1] in 64..127 else bytes[0] and 0xfe == 0xfc
    }

    /** The subnets this device is in: a server there is local even when its address is a public one (IPv6). */
    private fun deviceSubnets(): List<Subnet> = runCatching {
        NetworkInterface.getNetworkInterfaces().toList()
            .filter { it.isUp && !it.isLoopback && !it.isPointToPoint }
            .flatMap { it.interfaceAddresses }
            .map { Subnet(it.address, it.networkPrefixLength.toInt()) }
    }.getOrDefault(emptyList())
}
