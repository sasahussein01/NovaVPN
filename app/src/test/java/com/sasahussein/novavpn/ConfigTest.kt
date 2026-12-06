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
}
