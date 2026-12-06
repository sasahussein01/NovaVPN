package com.sasahussein.novavpn

import com.wireguard.config.Config
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.StringReader

class ConfigTest {
    private val warp = """
[Interface]
PrivateKey = UL8LlIQwBA3cqu+KgOQ1iDkdWWBs/+bToz4/oS5BBlc=
Address = 172.16.0.2/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
Endpoint = engage.cloudflareclient.com:2408
AllowedIPs = 0.0.0.0/0, ::/0
""".trimIndent()

    @Test
    fun warpConfigIsValidForTheTunnelLibrary() {
        val c = Config.parse(BufferedReader(StringReader(warp)))
        assertEquals(1, c.peers.size)
        assertEquals(1280, c.`interface`.mtu.get())
        assertEquals("172.16.0.2", c.`interface`.addresses.first().address.hostAddress)
        assertTrue(c.peers[0].allowedIps.any { it.toString() == "0.0.0.0/0" })
        assertTrue(c.toWgQuickString().contains("engage.cloudflareclient.com:2408"))
    }

    @Test
    fun netherlandsConfigIsValidForTheTunnelLibrary() {
        val c = Config.parse(BufferedReader(StringReader(Servers.NL_CONF)))
        assertEquals(1, c.peers.size)
        assertEquals("91.148.245.70", c.peers[0].endpoint.get().host)
        assertEquals(51820, c.peers[0].endpoint.get().port)
    }

    /** The config the app builds now: both families, DNS for both, numeric endpoint. */
    @Test
    fun generatedWarpConfigIsDualStackAndLeakFree() {
        val text = Warp.build(
            "UL8LlIQwBA3cqu+KgOQ1iDkdWWBs/+bToz4/oS5BBlc=",
            "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "172.16.0.2", "2606:4700:110:872a:60d:79ba:d817:20c4", "162.159.192.8:2408"
        )
        val c = Config.parse(BufferedReader(StringReader(text)))
        assertEquals(2, c.`interface`.addresses.size)
        assertTrue(c.`interface`.addresses.any { it.address == java.net.InetAddress.getByName("172.16.0.2") })
        assertTrue(c.`interface`.addresses.any { it.address == java.net.InetAddress.getByName("2606:4700:110:872a:60d:79ba:d817:20c4") })
        // DNS must be set inside the tunnel for both families, otherwise queries leak to the carrier.
        assertEquals(4, c.`interface`.dnsServers.size)
        assertTrue(c.`interface`.dnsServers.any { it == java.net.InetAddress.getByName("1.1.1.1") })
        assertTrue(c.`interface`.dnsServers.any { it == java.net.InetAddress.getByName("2606:4700:4700::1111") })
        assertEquals(1280, c.`interface`.mtu.get())
        val peer = c.peers[0]
        assertTrue(peer.allowedIps.any { it.mask == 0 && it.address is java.net.Inet4Address })
        assertTrue(peer.allowedIps.any { it.mask == 0 && it.address is java.net.Inet6Address })
        // A numeric endpoint means the handshake never needs DNS to bootstrap.
        assertEquals("162.159.192.8", peer.endpoint.get().host)
        assertEquals(2408, peer.endpoint.get().port)
    }

    @Test
    fun endpointCanBeSwappedForFailover() {
        val base = Warp.build("UL8LlIQwBA3cqu+KgOQ1iDkdWWBs/+bToz4/oS5BBlc=",
            "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "172.16.0.2", "", "162.159.192.8:2408")
        val swapped = Warp.withEndpoint(base, "162.159.195.1:2408")
        val c = Config.parse(BufferedReader(StringReader(swapped)))
        assertEquals("162.159.195.1", c.peers[0].endpoint.get().host)
        assertEquals(2408, c.peers[0].endpoint.get().port)
        assertEquals(1, c.`interface`.addresses.size)
    }
}
