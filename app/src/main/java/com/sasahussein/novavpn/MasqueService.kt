package com.sasahussein.novavpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import hev.htproxy.TProxyService
import java.io.File

/** State the UI reads. Written by [MasqueService], polled by the screen. */
object Engine {
    enum class Phase { IDLE, CONNECTING, CONNECTED, ERROR }

    @Volatile var phase = Phase.IDLE
    @Volatile var detail = ""
    @Volatile var exitIp: String? = null
    @Volatile var exitCountry: String? = null
    @Volatile var tx = 0L
    @Volatile var rx = 0L
    @Volatile var since = 0L
    @Volatile var transport = "QUIC"   // what is actually carrying the tunnel
    @Volatile var chosen = ""          // how it was chosen, in words the user can read

    fun reset() {
        phase = Phase.IDLE; detail = ""; exitIp = null; exitCountry = null
        tx = 0; rx = 0; since = 0; transport = "QUIC"; chosen = ""
    }
}

/**
 * MASQUE tunnel.
 *
 * usque carries the traffic to Cloudflare over HTTP/3 (or HTTP/2 as a fallback) and exposes it as
 * a SOCKS5 proxy; hev-socks5-tunnel takes the packets from our tun descriptor and turns them into
 * SOCKS5 connections. This app's own uid is excluded from the tunnel, otherwise the tunnel's own
 * transport would be routed back into itself and deadlock.
 *
 * Nothing here reports success on faith: the interface only counts as connected once a real
 * request through the tunnel comes back from Cloudflare with warp on, and every failure path tears
 * the interface down before it reports anything.
 */
class MasqueService : VpnService() {

    companion object {
        const val ACTION_START = "com.sasahussein.novavpn.MASQUE_START"
        const val ACTION_STOP = "com.sasahussein.novavpn.MASQUE_STOP"
        private const val CHANNEL = "nova_tunnel"
        private const val NOTIF_ID = 7

        fun start(ctx: Context) {
            val i = Intent(ctx, MasqueService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, MasqueService::class.java).setAction(ACTION_STOP))
        }
    }

    @Volatile private var worker: Thread? = null
    @Volatile private var watchdog: Thread? = null
    @Volatile private var stopping = false
    private var tun: ParcelFileDescriptor? = null
    private var socks: Masque.Socks? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopEngine()
            return START_NOT_STICKY
        }
        if (worker?.isAlive == true) return START_STICKY
        stopping = false
        startForegroundSafe()
        worker = Thread { bringUp() }.also { it.isDaemon = true; it.start() }
        return START_STICKY
    }

    private fun startForegroundSafe() {
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                if (nm.getNotificationChannel(CHANNEL) == null) {
                    nm.createNotificationChannel(NotificationChannel(CHANNEL, "Tunnel", NotificationManager.IMPORTANCE_LOW))
                }
            }
            val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val n: Notification = if (Build.VERSION.SDK_INT >= 26) {
                Notification.Builder(this, CHANNEL)
                    .setContentTitle("Nova VPN")
                    .setContentText("Tunnel active")
                    .setSmallIcon(android.R.drawable.ic_lock_lock)
                    .setContentIntent(open)
                    .setOngoing(true)
                    .build()
            } else {
                @Suppress("DEPRECATION")
                Notification.Builder(this)
                    .setContentTitle("Nova VPN")
                    .setContentText("Tunnel active")
                    .setSmallIcon(android.R.drawable.ic_lock_lock)
                    .setContentIntent(open)
                    .setOngoing(true)
                    .build()
            }
            startForeground(NOTIF_ID, n)
        } catch (_: Exception) { }
    }

    private fun bringUp() {
        Engine.reset()
        Engine.phase = Engine.Phase.CONNECTING
        try {
            if (!Prefs.tosAccepted(this)) {
                fail("Could not connect: Cloudflare's terms have not been accepted yet")
                return
            }
            Engine.detail = "Registering the tunnel\u2026"
            val why = StringBuilder()
            val cfg = Masque.ensureConfig(this, why)
            if (cfg == null) { fail("Could not connect: $why"); return }

            val pref = Prefs.transport(this)
            var useH2 = pref == "h2"
            var runCfg = cfg
            if (pref == "auto" && !forcedAlt) {
                Engine.detail = "Measuring QUIC and HTTP/2\u2026"
                val trials = ArrayList<Masque.Trial>()
                val t0 = System.currentTimeMillis()
                for (h2 in listOf(false, true)) {
                    for (ep in Masque.candidates(cfg, h2)) {
                        if (stopping) { stopEngine(); return }
                        if (System.currentTimeMillis() - t0 > 55000) break
                        Engine.detail = "Measuring " + (if (h2) "HTTP/2 " else "QUIC ") + ep + "\u2026"
                        Masque.measure(this, cfg, h2, ep)?.let { trials.add(it) }
                    }
                }
                remember(trials)
                val best = trials.filter { it.mbps > 0 }.maxByOrNull { it.mbps }
                    ?: trials.minByOrNull { it.latencyMs }
                if (best != null) {
                    useH2 = best.http2
                    lastWasH2 = useH2
                    Engine.transport = if (useH2) "HTTP/2" else "QUIC"
                    Engine.chosen = "Auto picked " + Engine.transport + " via " + best.endpoint + " \u00b7 " + summary(trials)
                    runCfg = withEndpoint(cfg, useH2, best.endpoint)
                } else {
                    Engine.transport = "QUIC"
                    Engine.chosen = "Auto: nothing answered the speed test, using QUIC"
                }
            } else if (forcedAlt) {
                useH2 = !lastWasH2
                Engine.transport = if (useH2) "HTTP/2" else "QUIC"
                Engine.chosen = "Auto: switched to " + Engine.transport + " because the first one was slow"
                runCfg = withEndpoint(cfg, useH2, Prefs.endpoint(this).takeIf { it != "auto" && it.isNotEmpty() }
                    ?: if (useH2) "162.159.198.2" else "162.159.198.1")
            } else {
                val ep = Prefs.endpoint(this)
                Engine.transport = if (useH2) "HTTP/2" else "QUIC"
                if (ep != "auto" && ep.isNotEmpty()) runCfg = withEndpoint(cfg, useH2, ep)
                Engine.chosen = "Fixed: " + Engine.transport + (if (ep == "auto" || ep.isEmpty()) "" else " via $ep")
            }
            Engine.detail = "Opening the tunnel\u2026"
            val s = Masque.startSocks(this, runCfg, useH2)
            if (s == null) { fail("Could not connect: the tunnel would not start"); return }
            socks = s
            if (!Masque.waitPort(Masque.SOCKS_PORT, 25000) { s.proc.isAlive }) {
                fail("Could not connect: the tunnel did not open")
                return
            }

            Engine.detail = "Bringing the interface up\u2026"
            val b = Builder()
            b.setSession("Nova VPN")
            b.addAddress("10.111.222.2", 32)
            b.addAddress("fd00:1:fd00:1::2", 128)
            b.addRoute("0.0.0.0", 0)
            b.addRoute("::", 0)
            b.addDnsServer("1.1.1.1")
            b.addDnsServer("2606:4700:4700::1111")
            b.setMtu(Prefs.mtu(this))
            // Our own traffic must stay outside, or the tunnel's transport loops back into itself.
            try { b.addDisallowedApplication(packageName) } catch (_: Exception) { }
            val fd = try { b.establish() } catch (e: Exception) { null }
            if (fd == null) { fail("Could not connect: Android refused the interface"); return }
            tun = fd

            val started = try {
                TProxyService.TProxyStartService(hevConfig().absolutePath, fd.fd)
            } catch (e: Throwable) {
                fail("Could not connect: the forwarder failed (${e.message ?: e.javaClass.simpleName})")
                return
            }
            if (!started) { fail("Could not connect: the forwarder would not start"); return }
            if (stopping) { stopEngine(); return }

            Engine.detail = "Checking the exit\u2026"
            var ok: Triple<String, String, Boolean>? = null
            for (i in 0 until 8) {
                val t = Masque.traceViaProxy()
                if (t != null && t.third) { ok = t; break }
                Thread.sleep(1200)
                if (stopping) { stopEngine(); return }
            }
            if (ok == null) { fail("Could not connect: traffic did not reach Cloudflare"); return }

            Engine.exitIp = ok.first
            Engine.exitCountry = ok.second
            Engine.since = System.currentTimeMillis()
            Engine.phase = Engine.Phase.CONNECTED
            Engine.detail = ""
            startWatchdog()
        } catch (e: Throwable) {
            fail("Could not connect: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    /** Sending with nothing coming back means the tunnel is dead, not idle. */
    private fun startWatchdog() {
        watchdog = Thread {
            var lastTx = 0L
            var lastRx = 0L
            var dead = 0
            var slow = 0
            var seenTraffic = false
            while (Engine.phase == Engine.Phase.CONNECTED && !stopping) {
                try { Thread.sleep(1000) } catch (_: Exception) { break }
                val st = stats()
                val dTx = st[0] - lastTx
                val dRx = st[1] - lastRx
                lastTx = st[0]; lastRx = st[1]
                Engine.tx = st[0]; Engine.rx = st[1]
                if (dTx > 0 && dRx == 0L) dead++ else dead = 0
                if (dead >= 12) {
                    fail("No reply from the tunnel \u2014 disconnected")
                    return@Thread
                }
                if (dRx > 0) seenTraffic = true
                // Under about 0.5 Mbps with traffic flowing, for half a minute, counts as degraded.
                if (seenTraffic && dRx in 1..60000) slow++ else if (dRx > 60000) slow = 0
                if (slow >= 30 && Prefs.transport(this@MasqueService) == "auto" && !forcedAlt) {
                    forcedAlt = true
                    restartOnAlternate()
                    return@Thread
                }
            }
        }.also { it.isDaemon = true; it.start() }
    }

    private fun stats(): LongArray = try {
        val a = TProxyService.TProxyGetStats()
        if (a != null && a.size >= 2) longArrayOf(a[0], a[1]) else longArrayOf(0, 0)
    } catch (_: Throwable) { longArrayOf(0, 0) }

    private fun hevConfig(): File {
        val f = File(filesDir, "hev.yaml")
        f.writeText(
            """
tunnel:
  mtu: ${Prefs.mtu(this)}
  ipv4: 10.111.222.2
  ipv6: 'fd00:1:fd00:1::2'
socks5:
  port: ${Masque.SOCKS_PORT}
  address: 127.0.0.1
  udp: 'udp'
misc:
  log-level: warn
  connect-timeout: 10000
""".trimIndent()
        )
        return f
    }

    @Volatile private var lastWasH2 = false
    @Volatile private var forcedAlt = false

    private fun withEndpoint(cfg: File, h2: Boolean, ep: String): File = try {
        val j = org.json.JSONObject(cfg.readText())
        j.put(if (h2) "endpoint_h2_v4" else "endpoint_v4", ep)
        val f = File(cfg.parentFile, "run.json")
        f.writeText(j.toString())
        f
    } catch (_: Exception) { cfg }

    private fun summary(t: List<Masque.Trial>): String = t.joinToString("  ") {
        (if (it.http2) "H2 " else "QUIC ") + it.endpoint + " " +
            String.format(java.util.Locale.US, "%.1f", it.mbps) + " Mbps"
    }

    /** Kept so the Speed screen can show what each method measured on this phone and this line. */
    private fun remember(t: List<Masque.Trial>) {
        val arr = org.json.JSONArray()
        for (x in t) arr.put(
            org.json.JSONObject().put("h2", x.http2).put("ep", x.endpoint)
                .put("mbps", x.mbps).put("ms", x.latencyMs).put("at", System.currentTimeMillis())
        )
        Prefs.setResults(this, arr.toString())
    }

    /** Auto only: the transport in use went slow, so switch once instead of sitting slow. */
    private fun restartOnAlternate() {
        Engine.detail = "Auto: the tunnel slowed down, switching transport\u2026"
        Engine.phase = Engine.Phase.CONNECTING
        runCatching { TProxyService.TProxyStopService() }
        runCatching { tun?.close() }; tun = null
        runCatching { socks?.proc?.destroy() }; socks = null
        try { Thread.sleep(800) } catch (_: Exception) { }
        bringUp()
    }

    private fun fail(message: String) {
        Engine.detail = message
        Engine.phase = Engine.Phase.ERROR
        stopEngine()
    }

    private fun stopEngine() {
        stopping = true
        Engine.phase = if (Engine.phase == Engine.Phase.ERROR) Engine.Phase.ERROR else Engine.Phase.IDLE
        try { TProxyService.TProxyStopService() } catch (_: Throwable) { }
        try { tun?.close() } catch (_: Exception) { }
        tun = null
        try { socks?.proc?.destroy() } catch (_: Exception) { }
        socks = null
        try { stopForeground(true) } catch (_: Exception) { }
        stopSelf()
    }

    override fun onRevoke() {
        fail("Android closed the tunnel")
        super.onRevoke()
    }

    override fun onDestroy() {
        stopping = true
        try { TProxyService.TProxyStopService() } catch (_: Throwable) { }
        try { tun?.close() } catch (_: Exception) { }
        try { socks?.proc?.destroy() } catch (_: Exception) { }
        if (Engine.phase == Engine.Phase.CONNECTED) Engine.phase = Engine.Phase.IDLE
        super.onDestroy()
    }
}
