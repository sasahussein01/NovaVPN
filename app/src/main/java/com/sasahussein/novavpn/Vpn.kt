package com.sasahussein.novavpn

import android.content.Context
import com.wireguard.android.backend.Tunnel
import com.wireguard.crypto.KeyPair
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.StringReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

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
    fun servers(c: Context): String? = p(c).getString("servers_json", null)
    fun setServers(c: Context, v: String) = p(c).edit().putString("servers_json", v).apply()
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
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = KgTUh3KLijVluDvNpzDCJJfrJ7EyLzYLmdHCksG4sRg=
Endpoint = 91.148.245.70:51820
AllowedIPs = 0.0.0.0/0
""".trimIndent()

    private val builtin = listOf(
        Server("warp", "Fastest", "\u26A1", "Auto · Cloudflare edge", "", 0),
        Server("nl", "Netherlands", "\uD83C\uDDF3\uD83C\uDDF1", "Amsterdam · verified", NL_CONF, 0)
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
        var replaced = false
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.getString("id") == s.id) { replaced = true } else next.put(o)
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
                java.net.InetAddress.getByName(ep.first)
                (System.currentTimeMillis() - t1).toInt()
            } catch (_: Exception) { 0 }
        }
    }


}

object Warp {
    private fun iso(): String {
        val f = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        f.timeZone = java.util.TimeZone.getTimeZone("UTC")
        return f.format(Date())
    }

    fun register(): String {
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
        val peer = cfg.getJSONArray("peers").getJSONObject(0).getString("public_key")
        val addr = cfg.getJSONObject("interface").getJSONObject("addresses").getString("v4")
        return """
[Interface]
PrivateKey = $priv
Address = $addr/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280

[Peer]
PublicKey = $peer
Endpoint = engage.cloudflareclient.com:2408
AllowedIPs = 0.0.0.0/0, ::/0
""".trimIndent()
    }
}

object Ip {
    fun fetch(): String? = try {
        val c = URL("https://api.ipify.org").openConnection() as HttpURLConnection
        c.connectTimeout = 5000
        c.readTimeout = 5000
        c.inputStream.bufferedReader().readText().trim()
    } catch (_: Exception) { null }
}

object Conf {
    fun parse(text: String) = com.wireguard.config.Config.parse(BufferedReader(StringReader(text)))
}
