package com.sasahussein.novavpn

import android.content.Context
import android.net.ConnectivityManager
import com.wireguard.android.backend.Tunnel
import com.wireguard.crypto.KeyPair
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.StringReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.Random

data class Server(
    val id: String,
    val country: String,
    val flag: String,
    val city: String,
    val conf: String,
    var ping: Int = 0
) {
    val isWarp: Boolean get() = id == "warp"

    fun endpoint(): Pair<String, Int>? {
        if (isWarp) return "engage.cloudflareclient.com" to 2408
        val line = conf.lineSequence().firstOrNull { it.trim().startsWith("Endpoint", true) } ?: return null
        val v = line.substringAfter('=').trim()
        val host = v.substringBeforeLast(':').trim()
        val port = v.substringAfterLast(':').trim().toIntOrNull() ?: 51820
        return host to port
    }
}

class AppTunnel(private val n: String, private val cb: (Tunnel.State) -> Unit) : Tunnel {
    override fun getName(): String = n
    override fun onStateChange(newState: Tunnel.State) = cb(newState)
}

object Prefs {
    private fun p(c: Context) = c.getSharedPreferences("nova", Context.MODE_PRIVATE)
    fun warp(c: Context): String? = p(c).getString("warp_conf", null)
    fun setWarp(c: Context, v: String) = p(c).edit().putString("warp_conf", v).apply()
    fun warpEndpoints(c: Context): String? = p(c).getString("warp_eps", null)
    fun setWarpEndpoints(c: Context, v: String) = p(c).edit().putString("warp_eps", v).apply()
    fun servers(c: Context): String? = p(c).getString("servers_json", null)
    fun setServers(c: Context, v: String) = p(c).edit().putString("servers_json", v).apply()
    fun tosAccepted(c: Context): Boolean = p(c).getBoolean("warp_tos", false)
    fun setTos(c: Context) = p(c).edit().putBoolean("warp_tos", true).apply()
    fun clearTos(c: Context) = p(c).edit().remove("warp_tos").apply()
    fun engine(c: Context): String = p(c).getString("engine", "masque") ?: "masque"
    /** MASQUE transport: "auto" (measured), "quic" or "h2". */
    fun transport(c: Context): String = p(c).getString("transport", "auto") ?: "auto"
    fun setTransport(c: Context, v: String) = p(c).edit().putString("transport", v).apply()
    /** Pinned Cloudflare endpoint, or "auto". */
    fun endpoint(c: Context): String = p(c).getString("endpoint", "auto") ?: "auto"
    fun setEndpoint(c: Context, v: String) = p(c).edit().putString("endpoint", v).apply()
    /** Tunnel MTU. 1280 is the safe default. */
    fun mtu(c: Context): Int = p(c).getInt("mtu", 1280)
    fun setMtu(c: Context, v: Int) = p(c).edit().putInt("mtu", v).apply()
    /** Last measured results, as JSON: [{h2, ep, mbps, ms, at}]. */
    fun results(c: Context): String = p(c).getString("results", "") ?: ""
    fun setResults(c: Context, v: String) = p(c).edit().putString("results", v).apply()
    fun setEngine(c: Context, v: String) = p(c).edit().putString("engine", v).apply()
    fun selected(c: Context): String? = p(c).getString("selected", null)
    fun setSelected(c: Context, v: String) = p(c).edit().putString("selected", v).apply()
}

object Servers {
    const val LIST_URL = "https://raw.githubusercontent.com/sasahussein01/NovaVPN/main/servers.json"

    private const val WARP_FLAG = "\uD83C\uDF10"

    val NL_CONF = """
[Interface]
PrivateKey = cFuy+7Ybh6Wg6q2LlBAVyxISBKP0/fmsJICz3HNY4EY=
Address = 100.64.118.180/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1420

[Peer]
PublicKey = KgTUh3KLijVluDvNpzDCJJfrJ7EyLzYLmdHCksG4sRg=
Endpoint = 91.148.245.70:51820
AllowedIPs = 0.0.0.0/0, ::/0
""".trimIndent()

    private val builtin = listOf(
        Server("warp", "Fastest", "\u26A1", "Auto \u00B7 Cloudflare edge", "", 0),
        Server("nl", "Netherlands", "\uD83C\uDDF3\uD83C\uDDF1", "Amsterdam \u00B7 verified", NL_CONF, 0)
    )

    fun all(c: Context): List<Server> {
        val out = ArrayList<Server>()
        out.addAll(builtin)
        val stored = Prefs.servers(c)
        if (stored != null) {
            try {
                val arr = JSONArray(stored)
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val s = Server(o.getString("id"), o.getString("country"), o.optString("flag", WARP_FLAG),
                        o.optString("city", ""), o.getString("conf"), o.optInt("ping", 0))
                    if (out.none { it.id == s.id }) out.add(s)
                }
            } catch (_: Exception) { }
        }
        return out
    }

    fun save(c: Context, s: Server) {
        val arr = try { JSONArray(Prefs.servers(c) ?: "[]") } catch (_: Exception) { JSONArray() }
        val next = JSONArray()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.getString("id") == s.id) {} else next.put(o)
        }
        next.put(JSONObject().put("id", s.id).put("country", s.country).put("flag", s.flag)
            .put("city", s.city).put("conf", s.conf).put("ping", s.ping))
        Prefs.setServers(c, next.toString())
    }

    fun find(c: Context, id: String?): Server = all(c).firstOrNull { it.id == id } ?: all(c).first()

    fun merge(c: Context, json: String): Int {
        val arr = JSONArray(json)
        var n = 0
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            val id = o.optString("id")
            if (id.isEmpty() || id == "warp") continue
            save(c, Server(id, o.optString("country", id), o.optString("flag", WARP_FLAG),
                o.optString("city", ""), o.getString("conf"), o.optInt("ping", 0)))
            n++
        }
        return n
    }

    fun ping(s: Server, timeoutMs: Int = 1500): Int {
        val ep = s.endpoint() ?: return 0
        val t0 = System.currentTimeMillis()
        return try {
            Socket().use { it.connect(InetSocketAddress(ep.first, ep.second), timeoutMs) }
            (System.currentTimeMillis() - t0).toInt()
        } catch (_: Exception) {
            try {
                val t1 = System.currentTimeMillis()
                InetAddress.getByName(ep.first)
                (System.currentTimeMillis() - t1).toInt()
            } catch (_: Exception) { 0 }
        }
    }
}

/**
 * WARP registration and config building.
 *
 * The config has to match what the 1.1.1.1 client puts on the interface, or apps still see the
 * carrier: both address families on the tun, DNS resolvers inside the tunnel for both families,
 * default routes for both families, MTU 1280. A numeric endpoint is used first so the handshake
 * never depends on resolving a hostname through the carrier's resolver.
 */
object Warp {
    data class Reg(val conf: String, val endpoints: List<String>)

    private fun iso(): String {
        val f = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        f.timeZone = java.util.TimeZone.getTimeZone("UTC")
        return f.format(Date())
    }

    fun register(): Reg {
        val kp = KeyPair()
        val priv = kp.privateKey.toBase64()
        val pub = kp.publicKey.toBase64()
        val body = JSONObject()
            .put("key", pub).put("install_id", "").put("fcm_token", "")
            .put("tos", iso()).put("model", "PC").put("locale", "en_US").toString()
        val conn = URL("https://api.cloudflareclient.com/v0a2158/reg").openConnection() as HttpURLConnection
        conn.requestMethod = "POST"
        conn.connectTimeout = 15000
        conn.readTimeout = 15000
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("Accept", "application/json")
        conn.setRequestProperty("User-Agent", "okhttp/3.12.1")
        conn.setRequestProperty("CF-Client-Version", "a-6.11-2223")
        conn.outputStream.write(body.toByteArray())
        val text = conn.inputStream.bufferedReader().readText()
        val json = JSONObject(text)
        val cfg = json.getJSONObject("config")
        val peerObj = cfg.getJSONArray("peers").getJSONObject(0)
        val peer = peerObj.getString("public_key")
        val addrs = cfg.getJSONObject("interface").getJSONObject("addresses")
        val v4 = addrs.optString("v4")
        val v6 = addrs.optString("v6")
        if (v4.isEmpty()) throw IllegalStateException("registration returned no IPv4 address")

        // Endpoint ladder: the address the API assigned us, then the hostname, then plain anycast.
        val eps = ArrayList<String>()
        val epObj = peerObj.optJSONObject("endpoint")
        val apiV4 = epObj?.optString("v4")?.substringBefore(':')?.trim()
        if (!apiV4.isNullOrEmpty()) eps.add("$apiV4:2408")
        epObj?.optString("host")?.let { if (it.isNotEmpty()) eps.add(it) }
        for (h in listOf("162.159.192.1", "162.159.192.2", "162.159.195.1", "188.114.96.1")) {
            val e = "$h:2408"
            if (eps.none { it == e }) eps.add(e)
        }

        val conf = build(priv, peer, v4, v6, eps.first())
        return Reg(conf, eps)
    }

    fun build(priv: String, peer: String, v4: String, v6: String, endpoint: String): String {
        val addr = if (v6.isNotEmpty()) "$v4/32, $v6/128" else "$v4/32"
        return """
[Interface]
PrivateKey = $priv
Address = $addr
DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001
MTU = 1280

[Peer]
PublicKey = $peer
Endpoint = $endpoint
AllowedIPs = 0.0.0.0/0, ::/0
""".trimIndent()
    }

    fun withEndpoint(conf: String, endpoint: String): String =
        conf.lineSequence().joinToString("\n") { line ->
            if (line.trim().startsWith("Endpoint", true)) "Endpoint = $endpoint" else line
        }

    fun endpoints(c: Context): List<String> {
        val raw = Prefs.warpEndpoints(c) ?: return listOf("162.159.192.1:2408")
        return try {
            val arr = JSONArray(raw)
            val out = ArrayList<String>()
            for (i in 0 until arr.length()) out.add(arr.getString(i))
            if (out.isEmpty()) listOf("162.159.192.1:2408") else out
        } catch (_: Exception) { listOf("162.159.192.1:2408") }
    }

    fun saveReg(c: Context, r: Reg) {
        Prefs.setWarp(c, r.conf)
        Prefs.setWarpEndpoints(c, JSONArray(r.endpoints).toString())
    }
}

/** What Cloudflare says about us right now, from a request that actually went through the tunnel. */
data class Exit(val ip: String?, val country: String?, val warp: Boolean)

object Trace {
    private fun fetchOne(host: String): Exit? = try {
        val c = URL("https://$host/cdn-cgi/trace").openConnection() as HttpURLConnection
        c.connectTimeout = 6000
        c.readTimeout = 6000
        c.setRequestProperty("User-Agent", "NovaVPN")
        val text = c.inputStream.bufferedReader().readText()
        var ip: String? = null
        var loc: String? = null
        var warp = false
        for (l in text.lineSequence()) {
            when {
                l.startsWith("ip=") -> ip = l.removePrefix("ip=").trim()
                l.startsWith("loc=") -> loc = l.removePrefix("loc=").trim()
                l.startsWith("warp=") -> warp = l.removePrefix("warp=").trim() == "on"
            }
        }
        if (ip == null) null else Exit(ip, loc, warp)
    } catch (_: Exception) { null }

    fun v4(): Exit? = fetchOne("1.1.1.1")
    fun v6(): Exit? = fetchOne("[2606:4700:4700::1111]")
}

/** Which resolver actually answered, asked through the system's own DNS path. */
object Dns {
    private const val NAME = "o-o.myaddr.l.google.com"

    private fun buildQuery(tid: Int): ByteArray {
        val out = ArrayList<Byte>()
        fun u16(v: Int) { out.add((v shr 8).toByte()); out.add(v.toByte()) }
        u16(tid); u16(0x0100); u16(1); u16(0); u16(0); u16(0)
        for (part in NAME.split(".")) {
            out.add(part.length.toByte())
            for (ch in part) out.add(ch.code.toByte())
        }
        out.add(0)
        u16(16); u16(1)
        return out.toByteArray()
    }

    private fun parseTxt(data: ByteArray): String? {
        if (data.size < 12) return null
        val an = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
        var i = 12
        while (i < data.size) {
            val l = data[i].toInt() and 0xFF
            if (l == 0) { i += 1; break }
            if (l and 0xC0 != 0) { i += 2; break }
            i += l + 1
        }
        i += 4
        var last: String? = null
        for (n in 0 until an) {
            if (i >= data.size) break
            while (i < data.size) {
                val l = data[i].toInt() and 0xFF
                if (l == 0) { i += 1; break }
                if (l and 0xC0 != 0) { i += 2; break }
                i += l + 1
            }
            if (i + 10 > data.size) break
            val type = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            val rdlen = ((data[i + 8].toInt() and 0xFF) shl 8) or (data[i + 9].toInt() and 0xFF)
            i += 10
            if (i + rdlen > data.size) break
            if (type == 16) {
                var j = i
                val sb = StringBuilder()
                while (j < i + rdlen) {
                    val n2 = data[j].toInt() and 0xFF
                    sb.append(String(data, j + 1, minOf(n2, i + rdlen - j - 1)))
                    j += n2 + 1
                }
                last = sb.toString()
            }
            i += rdlen
        }
        return last
    }

    fun resolverIp(server: String, timeoutMs: Int = 4000): String? = try {
        val tid = Random().nextInt(65536)
        val pkt = buildQuery(tid)
        DatagramSocket().use { s ->
            s.soTimeout = timeoutMs
            s.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(server), 53))
            val buf = ByteArray(2048)
            val r = DatagramPacket(buf, buf.size)
            s.receive(r)
            parseTxt(buf.copyOf(r.length))
        }
    } catch (_: Exception) { null }

    fun systemServers(c: Context): List<String> = try {
        val cm = c.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val net = cm.activeNetwork
        val lp = if (net != null) cm.getLinkProperties(net) else null
        lp?.dnsServers?.mapNotNull { it.hostAddress }?.filter { !it.contains(':') } ?: emptyList()
    } catch (_: Exception) { emptyList() }
}

object Ip {
    fun fetch(): String? = Trace.v4()?.ip
}

object Conf {
    fun parse(text: String) = com.wireguard.config.Config.parse(BufferedReader(StringReader(text)))
}
