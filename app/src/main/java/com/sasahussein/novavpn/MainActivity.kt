package com.sasahussein.novavpn

import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var backend: GoBackend
    private lateinit var tunnel: AppTunnel
    private var server: Server? = null
    private var up = false
    private var busy = false
    private var startedAt = 0L
    private var lastRx = 0L
    private var lastTx = 0L
    private var lastTick = 0L
    private var deadTicks = 0
    private var statsJob: Job? = null

    private lateinit var btnPower: View
    private lateinit var core: View
    private lateinit var ring: View
    private lateinit var glow: View
    private lateinit var iconPower: ImageView
    private lateinit var tvStatus: TextView
    private lateinit var tvIp: TextView
    private lateinit var tvCountry: TextView
    private lateinit var tvFlag: TextView
    private lateinit var tvDown: TextView
    private lateinit var tvUp: TextView
    private lateinit var tvHandshake: TextView
    private lateinit var tvSession: TextView

    private fun isMasque() = Prefs.engine(this) == "masque"
    private fun isDns() = Prefs.engine(this) == "dns"

    private val permLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == RESULT_OK) startConnect() else {
            busy = false; render()
            toast("VPN permission is needed to connect")
        }
    }

    private val importLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@registerForActivityResult
        lifecycleScope.launch {
            val text = withContext(Dispatchers.IO) {
                try { contentResolver.openInputStream(uri)?.bufferedReader()?.readText() ?: "" } catch (e: Exception) { "" }
            }
            try {
                Conf.parse(text)
                val name = "Imported " + java.text.SimpleDateFormat("HH:mm", Locale.US).format(java.util.Date())
                val s = Server("imported-" + System.currentTimeMillis(), name, "\uD83D\uDCC4", "your config", text)
                Servers.save(this@MainActivity, s)
                server = s
                render()
                toast("Config added to locations")
            } catch (e: Exception) {
                toast("That file is not a valid WireGuard config")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        backend = GoBackend(this)
        tunnel = AppTunnel("nova") { state ->
            runOnUiThread {
                if (state != Tunnel.State.UP && !isMasque() && !isDns()) { up = false; stopStats() }
                render()
            }
        }
        btnPower = findViewById(R.id.btnPower)
        core = findViewById(R.id.core)
        ring = findViewById(R.id.ring)
        glow = findViewById(R.id.glow)
        iconPower = findViewById(R.id.iconPower)
        tvStatus = findViewById(R.id.tvStatus)
        tvIp = findViewById(R.id.tvIp)
        tvCountry = findViewById(R.id.tvCountry)
        tvFlag = findViewById(R.id.tvFlag)
        tvDown = findViewById(R.id.tvDown)
        tvUp = findViewById(R.id.tvUp)
        tvHandshake = findViewById(R.id.tvHandshake)
        tvSession = findViewById(R.id.tvSession)

        server = Servers.find(this, Prefs.selected(this))
        render()
        tvIp.text = "IP  not connected"

        btnPower.setOnClickListener {
            if (busy) return@setOnClickListener
            if (up) disconnect() else ensurePermissionAndConnect()
        }
        findViewById<View>(R.id.btnLocation).setOnClickListener { showLocations() }
        findViewById<View>(R.id.btnSettings).setOnClickListener { showSettings() }
    }

    override fun onResume() {
        super.onResume()
        if (isDns()) {
            up = DnsEngine.up
            if (up) { if (startedAt == 0L) startedAt = System.currentTimeMillis(); startStats() } else stopStats()
            render()
            probeExit()
            return
        }
        if (isMasque()) {
            up = Engine.phase == Engine.Phase.CONNECTED
            if (up) { startedAt = System.currentTimeMillis(); startStats() } else stopStats()
            render()
            probeExit()
            return
        }
        lifecycleScope.launch {
            val live = withContext(Dispatchers.IO) {
                val st = runCatching { backend.getState(tunnel) == Tunnel.State.UP }.getOrDefault(false)
                st && handshake() > 0
            }
            if (!live && up) {
                withContext(Dispatchers.IO) { runCatching { backend.setState(tunnel, Tunnel.State.DOWN, null) } }
                up = false
                stopStats()
            }
            up = live
            if (up) startStats() else probeExit()
            render()
        }
    }

    private fun ensurePermissionAndConnect() {
        val prep = VpnService.prepare(this)
        if (prep != null) permLauncher.launch(prep) else startConnect()
    }

    /** Latest handshake seen by the WireGuard engine itself. 0 means the tunnel has never come up. */
    private fun handshake(): Long = try {
        val st = backend.getStatistics(tunnel)
        val key = st.peers().firstOrNull()
        if (key == null) 0L else st.peer(key)?.latestHandshakeEpochMillis() ?: 0L
    } catch (e: Exception) { 0L }

    private fun waitHandshake(budgetMs: Long): Boolean {
        val t0 = SystemClock.elapsedRealtime()
        while (SystemClock.elapsedRealtime() - t0 < budgetMs) {
            if (handshake() > 0) return true
            Thread.sleep(250)
        }
        return false
    }

    /**
     * WireGuard: brings the tunnel up and only reports success once the server has answered a
     * handshake. Returns null on success, or a reason the tunnel is not usable. Always leaves the
     * VpnService down when it fails, so the phone never keeps a tunnel that swallows traffic.
     */
    private fun openTunnel(s: Server): String? {
        val base: String
        val attempts: List<String?>
        try {
            if (s.isWarp) {
                var conf = Prefs.warp(this)
                if (conf == null) {
                    val r = Warp.register()
                    Warp.saveReg(this, r)
                    conf = r.conf
                }
                base = conf
                attempts = Warp.endpoints(this)
            } else {
                base = s.conf
                attempts = listOf<String?>(null)
            }
        } catch (e: Exception) {
            return "Could not register: " + (e.message ?: "network error")
        }

        var last = "no route to the server"
        for (ep in attempts) {
            val conf = if (ep == null) base else Warp.withEndpoint(base, ep)
            val started = try {
                backend.setState(tunnel, Tunnel.State.UP, Conf.parse(conf))
                true
            } catch (e: Exception) {
                last = e.message ?: "could not start the tunnel"
                false
            }
            if (!started) continue
            if (waitHandshake(7000)) return null
            runCatching { backend.setState(tunnel, Tunnel.State.DOWN, null) }
            last = "the server did not answer"
        }
        runCatching { backend.setState(tunnel, Tunnel.State.DOWN, null) }
        return "Could not connect: $last"
    }

    private fun startConnect() {
        if (isDns()) startDns() else if (isMasque()) startMasque() else startWireGuard()
    }

    /**
     * Cloudflare's terms are the user's to accept, not ours. -a only ever runs after this tap,
     * and the answer is remembered so it is asked once.
     */
    private fun showConsent(onAccept: () -> Unit) {
        val dlg = BottomSheetDialog(this)
        val v = layoutInflater.inflate(R.layout.sheet_consent, null)
        v.findViewById<View>(R.id.tvTerms).setOnClickListener {
            runCatching {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://www.cloudflare.com/application/terms/")))
            }.onFailure { toast("Search for Cloudflare application terms") }
        }
        v.findViewById<View>(R.id.btnNotNow).setOnClickListener {
            Prefs.clearTos(this)
            Masque.deleteConfig(this)
            dlg.dismiss()
            toast("Nothing was registered")
            render()
        }
        v.findViewById<View>(R.id.btnContinue).setOnClickListener {
            Prefs.setTos(this)
            dlg.dismiss()
            onAccept()
        }
        dlg.setContentView(v)
        dlg.show()
    }

    /** DNS only: no registration, no terms. Connected only after a real lookup went through it. */
    private fun startDns() {
        busy = true
        up = false
        tvIp.text = "IP  checking\u2026"
        tvHandshake.text = "\u2014"
        tvDown.text = "0.0"; tvUp.text = "0.0"; tvSession.text = ""
        render()
        DnsEngine.reset()
        DnsOnlyService.start(this)
        lifecycleScope.launch {
            var ok = false
            val t0 = System.currentTimeMillis()
            while (System.currentTimeMillis() - t0 < 8000 && !DnsEngine.up) delay(200)
            if (DnsEngine.up) {
                ok = withContext(Dispatchers.IO) {
                    runCatching { java.net.InetAddress.getByName("cloudflare.com") }.isSuccess
                } && DnsEngine.queries > 0
            }
            busy = false
            if (ok) {
                up = true
                startedAt = System.currentTimeMillis()
                lastRx = 0; lastTx = 0; lastTick = 0; deadTicks = 0
                render(); startStats(); probeExit()
            } else {
                val why = if (DnsEngine.detail.isEmpty() || DnsEngine.up) "a test lookup did not go through Cloudflare" else DnsEngine.detail
                DnsOnlyService.stop(this@MainActivity)
                up = false
                render(); toast("Could not connect: $why"); probeExit()
            }
        }
    }

    /** MASQUE: the service owns the tunnel and only reports connected once a real request got out. */
    private fun startMasque() {
        if (!Prefs.tosAccepted(this)) {
            busy = false
            showConsent { startMasque() }
            return
        }
        busy = true
        up = false
        tvIp.text = "IP  checking\u2026"
        tvHandshake.text = "\u2014"
        tvDown.text = "0.0"; tvUp.text = "0.0"; tvSession.text = ""
        render()
        Engine.reset()
        MasqueService.start(this)
        lifecycleScope.launch {
            val t0 = System.currentTimeMillis()
            while (System.currentTimeMillis() - t0 < 70000) {
                when (Engine.phase) {
                    Engine.Phase.CONNECTED -> {
                        busy = false; up = true
                        startedAt = System.currentTimeMillis()
                        lastRx = 0; lastTx = 0; lastTick = 0; deadTicks = 0
                        render(); startStats(); probeExit()
                        return@launch
                    }
                    Engine.Phase.ERROR -> {
                        busy = false; up = false
                        render(); toast(Engine.detail); probeExit()
                        return@launch
                    }
                    else -> delay(400)
                }
            }
            busy = false; up = false
            MasqueService.stop(this@MainActivity)
            render()
            toast("Could not connect: the tunnel timed out")
            probeExit()
        }
    }

    private fun startWireGuard() {
        val s = server ?: Servers.all(this).first()
        busy = true
        up = false
        tvIp.text = "IP  checking\u2026"
        tvHandshake.text = "\u2014"
        render()
        lifecycleScope.launch {
            val err = withContext(Dispatchers.IO) { openTunnel(s) }
            busy = false
            if (err == null) {
                up = true
                startedAt = System.currentTimeMillis()
                lastRx = 0; lastTx = 0; lastTick = 0; deadTicks = 0
                render()
                startStats()
                probeExit()
            } else {
                up = false
                stopStats()
                tvDown.text = "0.0"; tvUp.text = "0.0"; tvHandshake.text = "\u2014"; tvSession.text = ""
                render()
                toast(err)
                probeExit()
            }
        }
    }

    private fun disconnect() {
        busy = true
        render()
        if (isDns()) {
            DnsOnlyService.stop(this)
            busy = false; up = false
            stopStats()
            tvDown.text = "0.0"; tvUp.text = "0.0"; tvHandshake.text = "\u2014"; tvSession.text = ""
            render(); probeExit()
            return
        }
        if (isMasque()) {
            lifecycleScope.launch {
                MasqueService.stop(this@MainActivity)
                Engine.reset()
                busy = false
                up = false
                stopStats()
                tvDown.text = "0.0"; tvUp.text = "0.0"; tvHandshake.text = "\u2014"; tvSession.text = ""
                render()
                probeExit()
            }
            return
        }
        lifecycleScope.launch {
            withContext(Dispatchers.IO) { runCatching { backend.setState(tunnel, Tunnel.State.DOWN, null) } }
            busy = false
            up = false
            stopStats()
            tvDown.text = "0.0"; tvUp.text = "0.0"; tvHandshake.text = "\u2014"; tvSession.text = ""
            render()
            probeExit()
        }
    }

    private fun dropDead(reason: String) {
        lifecycleScope.launch {
            withContext(Dispatchers.IO) { runCatching { backend.setState(tunnel, Tunnel.State.DOWN, null) } }
            up = false
            busy = false
            stopStats()
            tvDown.text = "0.0"; tvUp.text = "0.0"; tvHandshake.text = "\u2014"; tvSession.text = ""
            render()
            toast(reason)
            probeExit()
        }
    }

    private fun startStats() {
        stopStats()
        deadTicks = 0
        statsJob = lifecycleScope.launch {
            while (isActive) {
                val masque = isMasque()
                val dns = isDns()
                var rx = 0L
                var tx = 0L
                if (dns) {
                    // Counters here are DNS answers, not bytes: nothing else passes through.
                    rx = DnsEngine.queries
                    tx = DnsEngine.queries
                } else if (masque) {
                    rx = Engine.rx
                    tx = Engine.tx
                } else {
                    val st = runCatching { backend.getStatistics(tunnel) }.getOrNull()
                    if (st != null) { rx = st.totalRx(); tx = st.totalTx() }
                }
                val now = System.currentTimeMillis()
                if (lastTick > 0) {
                    val dt = (now - lastTick).coerceAtLeast(1) / 1000.0
                    if (dns) {
                        tvDown.text = DnsEngine.queries.toString()
                        tvUp.text = "\u2014"
                    } else {
                    tvDown.text = String.format(Locale.US, "%.1f", (rx - lastRx) * 8.0 / 1e6 / dt)
                    tvUp.text = String.format(Locale.US, "%.1f", (tx - lastTx) * 8.0 / 1e6 / dt)
                    }
                    if (!masque && (tx - lastTx) > 0 && (rx - lastRx) == 0L) deadTicks++ else deadTicks = 0
                }
                lastRx = rx; lastTx = tx; lastTick = now
                if (dns) {
                    tvHandshake.text = "DoH"
                    if (!DnsEngine.up) {
                        up = false
                        stopStats()
                        render()
                        toast(if (DnsEngine.detail.isEmpty()) "DNS tunnel closed" else DnsEngine.detail)
                        probeExit()
                        return@launch
                    }
                } else if (masque) {
                    tvHandshake.text = Engine.transport
                    if (Engine.phase != Engine.Phase.CONNECTED) {
                        up = false
                        stopStats()
                        render()
                        toast(if (Engine.detail.isEmpty()) "Tunnel closed" else Engine.detail)
                        probeExit()
                        return@launch
                    }
                } else {
                    val hs = handshake()
                    tvHandshake.text = if (hs > 0) {
                        val s2 = ((now - hs) / 1000).coerceAtLeast(0)
                        if (s2 < 60) "${s2}s" else "${s2 / 60}m"
                    } else "\u2014"
                }
                val secs = ((now - startedAt) / 1000).coerceAtLeast(0)
                val total = rx + tx
                val human = if (dns) "${DnsEngine.queries} DNS answers" else when {
                    total > 1024 * 1024 * 1024 -> String.format(Locale.US, "%.2f GB", total / 1073741824.0)
                    total > 1024 * 1024 -> String.format(Locale.US, "%.1f MB", total / 1048576.0)
                    else -> String.format(Locale.US, "%.0f KB", total / 1024.0)
                }
                tvSession.text = String.format(Locale.US, "SESSION %02d:%02d  \u00B7  %s", secs / 60, secs % 60, human)
                if (!masque && deadTicks >= 10) {
                    dropDead("No reply from the tunnel \u2014 disconnected")
                    return@launch
                }
                delay(1000)
            }
        }
    }

    private fun stopStats() { statsJob?.cancel(); statsJob = null }

    /** The exit IP only ever comes from a request that went through a live tunnel. */
    private fun probeExit() {
        val wasUp = up
        if (isDns()) {
            tvIp.text = if (wasUp) "DNS only  \u00B7  IP unchanged" else "IP  not connected"
            return
        }
        if (isMasque()) {
            val ip = Engine.exitIp
            tvIp.text = when {
                wasUp && ip != null -> {
                    val cc = Engine.exitCountry
                    if (cc != null) "IP  $ip  \u00B7  $cc" else "IP  $ip"
                }
                wasUp -> "IP  unavailable"
                else -> "IP  not connected"
            }
            return
        }
        lifecycleScope.launch {
            val e = withContext(Dispatchers.IO) { if (wasUp) Trace.v4() else null }
            tvIp.text = when {
                e?.ip != null -> {
                    val cc = e.country?.takeIf { it.isNotEmpty() }
                    if (cc != null) "IP  ${e.ip}  \u00B7  $cc" else "IP  ${e.ip}"
                }
                wasUp -> "IP  unavailable"
                else -> "IP  not connected"
            }
        }
    }

    private fun render() {
        val s = server ?: Servers.all(this).first()
        tvCountry.text = if (isDns()) "DNS only \u00B7 Cloudflare" else if (isMasque()) "MASQUE \u00B7 Auto" else if (s.isWarp) "Fastest \u00B7 Auto" else s.country
        tvFlag.text = s.flag
        val dnsMode = isDns()
        findViewById<TextView>(R.id.unitDown).text = if (dnsMode) "DNS answers" else "Mbps"
        findViewById<TextView>(R.id.unitUp).text = if (dnsMode) "answers" else "Mbps"
        findViewById<TextView>(R.id.unitHs).text = if (dnsMode) "over HTTPS" else "ago"
        tvStatus.text = when {
            busy && up -> getString(R.string.disconnecting)
            busy -> getString(R.string.connecting)
            up -> getString(R.string.connected)
            else -> getString(R.string.tap_to_connect)
        }
        core.setBackgroundResource(if (up) R.drawable.core_on else R.drawable.core_off)
        ring.setBackgroundResource(if (up) R.drawable.ring_on else R.drawable.ring_off)
        iconPower.setColorFilter(if (up) 0xFF04140E.toInt() else 0xFF6F8299.toInt())
        if (up) {
            glow.animate().alpha(1f).setDuration(420).start()
            ring.animate().scaleX(1.06f).scaleY(1.06f).setDuration(1400).withEndAction {
                ring.animate().scaleX(1f).scaleY(1f).setDuration(1400).start()
            }.start()
        } else {
            glow.animate().alpha(0f).setDuration(320).start()
            ring.animate().cancel()
            ring.scaleX = 1f; ring.scaleY = 1f
        }
        tvDown.setTextColor(if (up) 0xFF2FE3A4.toInt() else 0xFF8296AC.toInt())
    }

    private fun showLocations() {
        val dlg = BottomSheetDialog(this)
        val v = layoutInflater.inflate(R.layout.sheet_locations, null)
        val list = v.findViewById<LinearLayout>(R.id.list)
        val items = Servers.all(this)
        for (s in items) {
            val row = layoutInflater.inflate(R.layout.item_location, list, false)
            row.findViewById<TextView>(R.id.flag).text = s.flag
            row.findViewById<TextView>(R.id.name).text = if (s.isWarp) "Fastest (auto)" else s.country
            row.findViewById<TextView>(R.id.sub).text = s.city
            val pingView = row.findViewById<TextView>(R.id.ping)
            pingView.text = if (s.isWarp) "AUTO" else if (s.ping > 0) "${s.ping} ms" else "\u2026"
            row.setOnClickListener {
                server = s
                Prefs.setSelected(this, s.id)
                render()
                dlg.dismiss()
                if (up) { disconnect(); lifecycleScope.launch { delay(600); startConnect() } }
            }
            list.addView(row)
            if (!s.isWarp) lifecycleScope.launch {
                val p = withContext(Dispatchers.IO) { Servers.ping(s) }
                s.ping = p
                pingView.text = if (p > 0) "$p ms" else "\u2014"
            }
        }
        dlg.setContentView(v)
        dlg.show()
    }

    /** Everything the app can tell about whether traffic is really leaving through the tunnel. */
    private fun runCheck(): String {
        val sb = StringBuilder()
        if (isDns() && DnsEngine.up) {
            val r = runCatching { java.net.InetAddress.getByName("one.one.one.one").hostAddress }.getOrNull()
            return "DNS only  \u00B7  lookups go to Cloudflare over HTTPS\nTest lookup  ${r ?: "failed"}\nAnswers so far  ${DnsEngine.queries}\nYour IP is not changed"
        }
        if (isMasque() && Engine.phase == Engine.Phase.CONNECTED) {
            val t = Masque.traceViaProxy()
            sb.append(if (t != null)
                "Tunnel exit  ${t.first}  ${t.second}  warp ${if (t.third) "on" else "off"}"
            else "Tunnel exit  no answer")
            sb.append("\nEngine  MASQUE ${Engine.transport}  MTU ${Prefs.mtu(this)}")
            if (Engine.chosen.isNotEmpty()) sb.append("\n").append(Engine.chosen)
            return sb.toString()
        }
        val v4 = Trace.v4()
        sb.append(if (v4?.ip != null)
            "IPv4 exit  ${v4.ip}  ${v4.country ?: ""}  warp ${if (v4.warp) "on" else "off"}"
        else "IPv4 exit  no answer")
        val v6 = Trace.v6()
        sb.append("\n").append(if (v6?.ip != null)
            "IPv6 exit  ${v6.ip}  ${v6.country ?: ""}  warp ${if (v6.warp) "on" else "off"}"
        else "IPv6 exit  no answer")
        val servers = Dns.systemServers(this)
        if (servers.isEmpty()) {
            sb.append("\nDNS  no resolver reported")
        } else {
            val r = Dns.resolverIp(servers.first())
            sb.append("\nDNS ${servers.first()}  answered by ${r ?: "no answer"}")
        }
        return sb.toString()
    }

    /** The Settings test row: one request through the tunnel, streamed as it goes. */
    private fun runMasqueTest(out: TextView) {
        out.visibility = View.VISIBLE
        out.text = "Starting the test\u2026"
        val sink = java.util.Collections.synchronizedList(ArrayList<String>())
        lifecycleScope.launch {
            val job = launch(Dispatchers.IO) { Masque.run(this@MainActivity, sink) }
            while (job.isActive) {
                val text = synchronized(sink) { sink.joinToString("\n") }
                if (text.isNotEmpty()) out.text = text
                delay(500)
            }
            val text = synchronized(sink) { sink.joinToString("\n") }
            out.text = text.ifEmpty { "The test produced no output." }
        }
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    /**
     * Speed screen. Every number here comes from a real download through the tunnel; nothing is
     * estimated. Tapping a method pins it, tapping Auto hands the choice back to the measurement.
     */
    private fun showSpeed() {
        val dlg = BottomSheetDialog(this)
        val v = layoutInflater.inflate(R.layout.sheet_speed, null)
        val list = v.findViewById<LinearLayout>(R.id.speedList)
        val status = v.findViewById<TextView>(R.id.tvSpeedStatus)
        val runBtn = v.findViewById<View>(R.id.btnRunSpeed)

        fun addRow(title: String, sub: String, onClick: (() -> Unit)?) {
            val row = LinearLayout(this)
            row.orientation = LinearLayout.VERTICAL
            row.setPadding(dp(12), dp(10), dp(12), dp(10))
            row.setBackgroundResource(R.drawable.bg_row)
            val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dp(8)
            row.layoutParams = lp
            if (onClick != null) {
                row.isClickable = true
                row.isFocusable = true
                row.setOnClickListener { onClick() }
            }
            row.addView(TextView(this).apply {
                text = title; setTextColor(0xFFE8EEF7.toInt()); textSize = 14f
            })
            row.addView(TextView(this).apply {
                text = sub; setTextColor(0xFF8296AC.toInt()); textSize = 11f
            })
            list.addView(row)
        }

        fun renderList() {
            list.removeAllViews()
            val auto = Prefs.transport(this) == "auto"
            addRow(
                if (auto) "Auto \u00b7 measuring now" else "Auto \u00b7 pick the fastest",
                "Measures QUIC and HTTP/2 on connect and keeps the faster" + if (auto) "" else " \u00b7 tap to use",
                {
                    Prefs.setTransport(this, "auto"); Prefs.setEndpoint(this, "auto")
                    renderList(); toast("Auto saved \u00b7 reconnect to use it")
                })
            val arr = runCatching { org.json.JSONArray(Prefs.results(this)) }.getOrNull()
            var shown = 0
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val h2 = o.optBoolean("h2")
                    val ep = o.optString("ep")
                    val mbps = o.optDouble("mbps", 0.0)
                    val ms = o.optLong("ms")
                    val name = (if (h2) "HTTP/2" else "QUIC") + " \u00b7 " + ep
                    val num = if (mbps > 0) String.format(Locale.US, "%.1f Mbps", mbps) else "no download"
                    addRow(name, "$num \u00b7 ${ms} ms \u00b7 tap to use this one", {
                        Prefs.setTransport(this, if (h2) "h2" else "quic")
                        Prefs.setEndpoint(this, ep)
                        renderList(); toast("Saved $name \u00b7 reconnect to use it")
                    })
                    shown++
                }
            }
            if (shown == 0) addRow("Nothing measured yet", "Press Run speed test to measure each method on your line", null)
        }
        renderList()

        runBtn.setOnClickListener {
            if (!Prefs.tosAccepted(this)) {
                showConsent { runSpeedTest(status) { runBtn.isEnabled = true; status.text = it; renderList() } }
                return@setOnClickListener
            }
            runBtn.isEnabled = false
            status.text = "Measuring \u2026 about a minute"
            runSpeedTest(status) { msg ->
                runBtn.isEnabled = true
                status.text = msg
                renderList()
            }
        }
        dlg.setContentView(v)
        dlg.show()
    }

    /** Runs a real download through each transport and endpoint, and remembers the numbers. */
    private fun runSpeedTest(status: TextView, done: (String) -> Unit) {
        lifecycleScope.launch {
            if (up) { disconnect(); delay(1600) }
            val why = StringBuilder()
            val trials = withContext(Dispatchers.IO) {
                val cfg = Masque.ensureConfig(applicationContext, why) ?: return@withContext null
                val out = ArrayList<Masque.Trial>()
                for (h2 in listOf(false, true)) {
                    for (ep in Masque.candidates(cfg, h2)) {
                        Masque.measure(applicationContext, cfg, h2, ep)?.let { out.add(it) }
                    }
                }
                out
            }
            if (trials == null) { done("Could not set the tunnel up: $why"); return@launch }
            val arr = org.json.JSONArray()
            for (x in trials) arr.put(
                org.json.JSONObject().put("h2", x.http2).put("ep", x.endpoint)
                    .put("mbps", x.mbps).put("ms", x.latencyMs).put("at", System.currentTimeMillis())
            )
            Prefs.setResults(this@MainActivity, arr.toString())
            done(if (trials.isEmpty()) "Nothing answered \u00b7 no number to show"
                 else "Measured ${trials.size} methods \u00b7 tap the fastest to use it")
        }
    }

    private fun showSettings() {
        val dlg = BottomSheetDialog(this)
        val v = layoutInflater.inflate(R.layout.sheet_settings, null)
        v.findViewById<TextView>(R.id.tvVersion).text = "Nova VPN " + BuildConfig.VERSION_NAME + " \u00B7 DNS + MASQUE + WireGuard"
        val engineSub = v.findViewById<TextView>(R.id.tvEngineSub)
        fun showEngine() {
            engineSub.text = when (Prefs.engine(this)) {
                "dns" -> "DNS only (full speed) \u00B7 tap to switch"
                "masque" -> "MASQUE full tunnel (HTTP/3) \u00B7 tap to switch"
                else -> "WireGuard \u00B7 tap to switch"
            }
        }
        showEngine()
        v.findViewById<View>(R.id.rowEngine).setOnClickListener {
            val next = when (Prefs.engine(this)) { "dns" -> "masque"; "masque" -> "wireguard"; else -> "dns" }
            Prefs.setEngine(this, next)
            showEngine()
            if (up) disconnect()
            render()
        }
        val speedSub = v.findViewById<TextView>(R.id.tvSpeedSub)
        fun showSpeedSub() {
            speedSub.text = when (Prefs.transport(this)) {
                "quic" -> "Fixed on QUIC (UDP 443) \u00b7 tap for speed test"
                "h2" -> "Fixed on HTTP/2 (TCP 443) \u00b7 tap for speed test"
                else -> "Auto measures both and keeps the faster \u00b7 tap for speed test"
            }
        }
        showSpeedSub()
        v.findViewById<View>(R.id.rowSpeed).setOnClickListener {
            dlg.dismiss()
            showSpeed()
        }
        val mtuSub = v.findViewById<TextView>(R.id.tvMtuSub)
        fun showMtu() {
            val m = Prefs.mtu(this)
            mtuSub.text = "$m" + (if (m == 1280) " (safe)" else " (test only: too high looks like pages that half-load)") +
                " \u00b7 tap to cycle \u00b7 applies on next connect"
        }
        showMtu()
        v.findViewById<View>(R.id.rowMtu).setOnClickListener {
            val next = when (Prefs.mtu(this)) { 1280 -> 1380; 1380 -> 1420; else -> 1280 }
            Prefs.setMtu(this, next)
            showMtu()
            if (up && isMasque()) disconnect()
        }
        v.findViewById<View>(R.id.rowAlwaysOn).setOnClickListener {
            runCatching {
                startActivity(Intent("android.settings.VPN_SETTINGS"))
            }.onFailure { toast("Open Settings \u2192 Network \u2192 VPN") }
        }
        v.findViewById<View>(R.id.rowImport).setOnClickListener {
            dlg.dismiss()
            importLauncher.launch(arrayOf("*/*"))
        }
        v.findViewById<View>(R.id.rowRefresh).setOnClickListener {
            val sub = v.findViewById<TextView>(R.id.tvRefreshSub)
            sub.text = "Refreshing\u2026"
            lifecycleScope.launch {
                val res = withContext(Dispatchers.IO) { fetchServers() }
                sub.text = res
            }
        }
        v.findViewById<View>(R.id.rowMasque).setOnClickListener {
            val out = v.findViewById<TextView>(R.id.tvMasque)
            if (!Prefs.tosAccepted(this)) showConsent { runMasqueTest(out) } else runMasqueTest(out)
        }
        v.findViewById<View>(R.id.rowCheck).setOnClickListener {
            val out = v.findViewById<TextView>(R.id.tvCheck)
            out.visibility = View.VISIBLE
            out.text = "Checking\u2026"
            lifecycleScope.launch {
                val res = withContext(Dispatchers.IO) { runCheck() }
                out.text = res
            }
        }
        dlg.setContentView(v)
        dlg.show()
    }

    private fun fetchServers(): String = try {
        val c = URL(Servers.LIST_URL).openConnection() as HttpURLConnection
        c.connectTimeout = 8000
        c.readTimeout = 8000
        val text = c.inputStream.bufferedReader().readText()
        val n = Servers.merge(this, text)
        if (n > 0) "Added $n verified server(s)" else "List is already up to date"
    } catch (e: Exception) {
        "Could not reach the server list"
    }

    private fun toast(m: String) = Toast.makeText(this, m, Toast.LENGTH_SHORT).show()
}
