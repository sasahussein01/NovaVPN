package com.sasahussein.novavpn

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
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
                up = state == Tunnel.State.UP
                if (!up) stopStats()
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

        btnPower.setOnClickListener {
            if (busy) return@setOnClickListener
            if (up) disconnect() else ensurePermissionAndConnect()
        }
        findViewById<View>(R.id.btnLocation).setOnClickListener { showLocations() }
        findViewById<View>(R.id.btnSettings).setOnClickListener { showSettings() }
        refreshIp()
    }

    override fun onResume() {
        super.onResume()
        runCatching { up = backend.getState(tunnel) == Tunnel.State.UP }
        if (up) startStats() else refreshIp()
        render()
    }

    private fun ensurePermissionAndConnect() {
        val prep = VpnService.prepare(this)
        if (prep != null) permLauncher.launch(prep) else startConnect()
    }

    private fun startConnect() {
        val s = server ?: Servers.all(this).first()
        busy = true
        render()
        lifecycleScope.launch {
            var error: String? = null
            val ok = withContext(Dispatchers.IO) {
                try {
                    var conf = s.conf
                    if (s.isWarp) {
                        conf = Prefs.warp(this@MainActivity) ?: Warp.register().also { Prefs.setWarp(this@MainActivity, it) }
                    }
                    backend.setState(tunnel, Tunnel.State.UP, Conf.parse(conf))
                    true
                } catch (e: Exception) {
                    error = e.message ?: e.javaClass.simpleName
                    false
                }
            }
            busy = false
            if (ok) {
                up = true
                startedAt = System.currentTimeMillis()
                lastRx = 0; lastTx = 0; lastTick = 0
                render()
                startStats()
                delay(1200)
                refreshIp()
            } else {
                up = false
                render()
                toast("Could not connect: " + (error ?: "unknown error"))
            }
        }
    }

    private fun disconnect() {
        busy = true
        render()
        lifecycleScope.launch {
            withContext(Dispatchers.IO) { runCatching { backend.setState(tunnel, Tunnel.State.DOWN, null) } }
            busy = false
            up = false
            stopStats()
            tvDown.text = "0.0"; tvUp.text = "0.0"; tvHandshake.text = "\u2014"; tvSession.text = ""
            render()
            refreshIp()
        }
    }

    private fun startStats() {
        stopStats()
        statsJob = lifecycleScope.launch {
            while (isActive) {
                val st = runCatching { backend.getStatistics(tunnel) }.getOrNull()
                if (st != null) {
                    val rx = st.totalRx()
                    val tx = st.totalTx()
                    val now = System.currentTimeMillis()
                    if (lastTick > 0) {
                        val dt = (now - lastTick).coerceAtLeast(1) / 1000.0
                        tvDown.text = String.format(Locale.US, "%.1f", (rx - lastRx) * 8.0 / 1e6 / dt)
                        tvUp.text = String.format(Locale.US, "%.1f", (tx - lastTx) * 8.0 / 1e6 / dt)
                    }
                    lastRx = rx; lastTx = tx; lastTick = now
                    val key = st.peers().firstOrNull()
                    val hs = if (key != null) st.peer(key)?.latestHandshakeEpochMillis() ?: 0L else 0L
                    tvHandshake.text = if (hs > 0) {
                        val s = ((now - hs) / 1000).coerceAtLeast(0)
                        if (s < 60) "${s}s" else "${s / 60}m"
                    } else "\u2014"
                    val secs = ((now - startedAt) / 1000).coerceAtLeast(0)
                    val total = rx + tx
                    val human = when {
                        total > 1024 * 1024 * 1024 -> String.format(Locale.US, "%.2f GB", total / 1073741824.0)
                        total > 1024 * 1024 -> String.format(Locale.US, "%.1f MB", total / 1048576.0)
                        else -> String.format(Locale.US, "%.0f KB", total / 1024.0)
                    }
                    tvSession.text = String.format(Locale.US, "SESSION %02d:%02d  \u00B7  %s", secs / 60, secs % 60, human)
                }
                delay(1000)
            }
        }
    }

    private fun stopStats() { statsJob?.cancel(); statsJob = null }

    private fun refreshIp() {
        lifecycleScope.launch {
            val ip = withContext(Dispatchers.IO) { Ip.fetch() }
            tvIp.text = if (ip != null) "IP  $ip" else "IP  unavailable"
        }
    }

    private fun render() {
        val s = server ?: Servers.all(this).first()
        tvCountry.text = if (s.isWarp) "Fastest \u00B7 Auto" else s.country
        tvFlag.text = s.flag
        if (busy) {
            tvStatus.text = if (up) getString(R.string.disconnecting) else getString(R.string.connecting)
        } else {
            tvStatus.text = if (up) getString(R.string.connected) else getString(R.string.tap_to_connect)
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

    private fun showSettings() {
        val dlg = BottomSheetDialog(this)
        val v = layoutInflater.inflate(R.layout.sheet_settings, null)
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
