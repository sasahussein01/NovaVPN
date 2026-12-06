package com.sasahussein.novavpn

import android.content.Context
import android.os.Build
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Locale
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * MASQUE engine plumbing.
 *
 * Cloudflare's own 1.1.1.1 app stopped using WireGuard as its default transport in December 2024
 * and moved to MASQUE: HTTP/3 over QUIC on UDP 443, with an HTTP/2 over TCP 443 fallback. On a
 * line that filters WireGuard by its handshake, that is the difference between working and not.
 *
 * usque (MIT, https://github.com/Diniboy1123/usque) is an open reimplementation of WARP's MASQUE
 * mode. It runs as a child process in SOCKS5 mode; hev-socks5-tunnel turns the tun into SOCKS5
 * connections to it.
 */
object Masque {

    const val BIN = "libusque.so"
    const val SOCKS_PORT = 1080
    private const val HOST = "127.0.0.1"

    class Result(val lines: List<String>, val ok: Boolean)

    fun binary(ctx: Context): File = File(ctx.applicationInfo.nativeLibraryDir, BIN)

    fun supportedAbi(): Boolean {
        val abis = if (Build.VERSION.SDK_INT >= 21) Build.SUPPORTED_ABIS else arrayOf(Build.CPU_ABI)
        return abis.any { it == "arm64-v8a" }
    }

    fun workDir(ctx: Context): File {
        val d = File(ctx.filesDir, "usque")
        if (!d.exists()) d.mkdirs()
        return d
    }

    fun configFile(ctx: Context): File = File(workDir(ctx), "config.json")

    /** Forget the registered device. Used when the user has not accepted the terms. */
    fun deleteConfig(ctx: Context) { runCatching { configFile(ctx).delete() } }

    private fun pb(ctx: Context, vararg args: String): ProcessBuilder {
        val bin = binary(ctx)
        val b = ProcessBuilder(listOf(bin.absolutePath) + args)
        b.directory(workDir(ctx))
        b.environment()["TMPDIR"] = ctx.cacheDir.absolutePath
        b.environment()["HOME"] = workDir(ctx).absolutePath
        b.environment()["LD_LIBRARY_PATH"] = ctx.applicationInfo.nativeLibraryDir
        return b
    }

    private fun drain(s: InputStream, into: StringBuilder): Thread {
        val t = Thread {
            try {
                s.bufferedReader().use { r ->
                    r.forEachLine { if (into.length < 20000) into.append(it).append('\n') }
                }
            } catch (_: Exception) { }
        }
        t.isDaemon = true
        t.start()
        return t
    }

    private fun tail(s: String, lines: Int = 3): String =
        s.trim().lines().filter { it.isNotBlank() }.takeLast(lines).joinToString(" | ").take(240)

    /** Runs a one-shot subcommand and returns exit code plus the last of its output. */
    private fun runOnce(ctx: Context, timeoutMs: Long, vararg args: String): Triple<Int, String, String> {
        val p = pb(ctx, *args).start()
        // usque asks for a terminal on some commands; a closed stdin makes it fail fast, not hang.
        try { p.outputStream.close() } catch (_: Exception) { }
        val out = StringBuilder()
        val err = StringBuilder()
        val t1 = drain(p.inputStream, out)
        val t2 = drain(p.errorStream, err)
        val killer = Thread {
            try {
                Thread.sleep(timeoutMs)
                if (p.isAlive) p.destroyForcibly()
            } catch (_: Exception) { }
        }
        killer.isDaemon = true
        killer.start()
        val done = p.waitFor(timeoutMs + 3000, java.util.concurrent.TimeUnit.MILLISECONDS)
        if (!done) p.destroyForcibly()
        t1.join(1500); t2.join(1500)
        return Triple(if (done) p.exitValue() else -1, out.toString(), err.toString())
    }

    /** Registers a WARP device once. Returns the config file, or null with the reason in [why]. */
    fun ensureConfig(ctx: Context, why: StringBuilder): File? {
        val cfg = configFile(ctx)
        if (cfg.exists()) return cfg
        if (!supportedAbi()) { why.append("this phone is 32-bit"); return null }
        if (!binary(ctx).exists()) { why.append("the tunnel binary is missing from the install"); return null }
        // -a accepts Cloudflare's terms: without it usque waits on a terminal prompt and never returns.
        val r = runOnce(ctx, 45000, "register", "-a", "-n", "NovaVPN", "-c", cfg.absolutePath)
        if (r.first != 0 || !cfg.exists()) {
            why.append("registration failed (exit ").append(r.first).append(") ")
                .append(tail(r.second + r.third, 2).ifEmpty { "no output from the tunnel" })
            return null
        }
        return cfg
    }

    class Socks(val proc: Process, val log: StringBuilder)

    fun startSocks(ctx: Context, cfg: File, http2: Boolean = false): Socks? {
        val args = ArrayList<String>()
        args.add("socks")
        args.add("-c"); args.add(cfg.absolutePath)
        args.add("-b"); args.add(HOST)
        args.add("-p"); args.add(SOCKS_PORT.toString())
        if (http2) args.add("--http2")
        val p = try { pb(ctx, *args.toTypedArray()).start() } catch (e: Exception) { return null }
        try { p.outputStream.close() } catch (_: Exception) { }
        val log = StringBuilder()
        drain(p.inputStream, log)
        drain(p.errorStream, log)
        return Socks(p, log)
    }

    fun waitPort(port: Int, budgetMs: Long, alive: () -> Boolean = { true }): Boolean {
        val end = System.currentTimeMillis() + budgetMs
        while (System.currentTimeMillis() < end) {
            try {
                Socket().use { it.connect(InetSocketAddress(HOST, port), 400) }
                return true
            } catch (_: Exception) {
                Thread.sleep(300)
            }
            if (!alive()) return false
        }
        return false
    }

    /** One request through the SOCKS5 proxy, which is the tunnel itself. */
    fun traceViaProxy(port: Int = SOCKS_PORT): Triple<String, String, Boolean>? {
        return try {
            val body = httpsViaSocks(HOST, port, "1.1.1.1", 443, "/cdn-cgi/trace")
            fun field(k: String) = body.lineSequence().firstOrNull { it.startsWith("$k=") }?.removePrefix("$k=")?.trim()
            val ip = field("ip") ?: return null
            Triple(ip, field("loc") ?: "?", field("warp") == "on")
        } catch (_: Exception) { null }
    }

    class Trial(val http2: Boolean, val endpoint: String, val latencyMs: Long, val mbps: Double)

    /** Cloudflare WARP endpoints we know about, ours first. Public addresses, no account needed. */
    fun candidates(cfg: File, http2: Boolean): List<String> {
        val key = if (http2) "endpoint_h2_v4" else "endpoint_v4"
        val own = try { org.json.JSONObject(cfg.readText()).optString(key, "") } catch (_: Exception) { "" }
        val def = if (http2) "162.159.198.2" else "162.159.198.1"
        val alts = if (http2) listOf("162.159.192.2") else listOf("162.159.192.1", "162.159.193.1")
        return (listOf(if (own.isEmpty()) def else own) + alts).distinct()
    }

    /**
     * One download through the SOCKS5 proxy, which is the tunnel. Returns bytes and milliseconds,
     * or null when the request did not work. Used for every speed number this app shows.
     */
    private fun httpsDownload(host: String, port: Int, path: String, maxBytes: Long): Pair<Long, Long>? {
        return try {
            val s = Socket()
            s.connect(InetSocketAddress(HOST, SOCKS_PORT), 8000)
            s.soTimeout = 25000
            val out: OutputStream = s.getOutputStream()
            val inp: InputStream = s.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00)); out.flush()
            val greet = ByteArray(2); readFully(inp, greet)
            if (greet[0].toInt() != 0x05 || greet[1].toInt() != 0x00) { s.close(); return null }
            val ip = java.net.InetAddress.getByName(host).address
            val req = ByteArray(4 + ip.size + 2)
            req[0] = 0x05; req[1] = 0x01; req[2] = 0x00
            req[3] = if (ip.size == 4) 0x01 else 0x04
            System.arraycopy(ip, 0, req, 4, ip.size)
            req[4 + ip.size] = ((port shr 8) and 0xFF).toByte()
            req[5 + ip.size] = (port and 0xFF).toByte()
            out.write(req); out.flush()
            val rep = ByteArray(4); readFully(inp, rep)
            if (rep[1].toInt() != 0x00) { s.close(); return null }
            val skip = when (rep[3].toInt()) {
                0x01 -> 6
                0x04 -> 18
                0x03 -> { val l = ByteArray(1); readFully(inp, l); (l[0].toInt() and 0xFF) + 2 }
                else -> { s.close(); return null }
            }
            readFully(inp, ByteArray(skip))
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = factory.createSocket(s, host, port, true) as SSLSocket
            ssl.soTimeout = 25000
            ssl.startHandshake()
            ssl.outputStream.write(("GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: NovaVPN\r\n" +
                "Accept: */*\r\nConnection: close\r\n\r\n").toByteArray())
            ssl.outputStream.flush()
            val buf = ByteArray(32768)
            var total = 0L
            val t0 = System.currentTimeMillis()
            while (total < maxBytes) {
                val n = ssl.inputStream.read(buf)
                if (n <= 0) break
                total += n
            }
            val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1)
            runCatching { ssl.close() }
            total to ms
        } catch (_: Exception) { null }
    }

    /** A real download through the live tunnel, in Mbps. Null when it did not go through. */
    fun speedViaProxy(bytes: Long = 3_000_000): Double? {
        val r = httpsDownload("speed.cloudflare.com", 443, "/__down?bytes=$bytes", bytes + 400_000) ?: return null
        if (r.first < 100_000) return null
        return r.first * 8.0 / 1e6 / (r.second / 1000.0)
    }

    /**
     * Starts usque on one transport and one endpoint, times a trace request and a small download
     * through it, then stops it. The live tunnel must be down: usque owns the SOCKS port.
     */
    fun measure(ctx: Context, cfg: File, http2: Boolean, endpoint: String): Trial? {
        val key = if (http2) "endpoint_h2_v4" else "endpoint_v4"
        val trial = File(cfg.parentFile, "trial.json")
        try {
            val j = org.json.JSONObject(cfg.readText())
            j.put(key, endpoint)
            trial.writeText(j.toString())
        } catch (_: Exception) { return null }
        val s = startSocks(ctx, trial, http2) ?: return null
        try {
            if (!waitPort(SOCKS_PORT, 12000) { s.proc.isAlive }) return null
            val t0 = System.currentTimeMillis()
            val t = traceViaProxy() ?: return null
            if (!t.third) return null
            val lat = System.currentTimeMillis() - t0
            val mbps = speedViaProxy(1_500_000) ?: 0.0
            return Trial(http2, endpoint, lat, mbps)
        } finally {
            runCatching { s.proc.destroy() }
            runCatching { s.proc.waitFor() }
            Thread.sleep(500)
        }
    }

    private fun probe(ctx: Context, http2: Boolean, cfg: File, log: MutableList<String>): String? {
        val s = startSocks(ctx, cfg, http2)
        if (s == null) { log.add("  could not start usque"); return null }
        try {
            if (!waitPort(SOCKS_PORT, 25000, { s.proc.isAlive })) {
                log.add("  proxy did not open on $HOST:$SOCKS_PORT")
                val e = tail(s.log.toString())
                if (e.isNotEmpty()) log.add("  usque said: $e")
                return null
            }
            val t = traceViaProxy()
            if (t == null) {
                log.add("  proxy answered but the request through it failed")
                val e = tail(s.log.toString())
                if (e.isNotEmpty()) log.add("  usque said: $e")
                return null
            }
            return "${t.first}  ${t.second}  warp ${if (t.third) "on" else "off"}"
        } finally {
            s.proc.destroy()
        }
    }

    /** The Settings test row: does MASQUE reach Cloudflare from this phone, over both transports. */
    fun run(ctx: Context, lines: MutableList<String> = ArrayList()): Result {
        var ok = false
        try {
            lines.add("Phone ABI  ${Build.SUPPORTED_ABIS.joinToString(", ")}")
            if (!supportedAbi()) {
                lines.add("This phone is 32-bit. The MASQUE tunnel needs a 64-bit ARM phone, so it cannot run here.")
                return Result(lines, false)
            }
            val v = runOnce(ctx, 8000, "version")
            val verText = (v.second + v.third).trim()
            if (v.first != 0 || verText.isEmpty()) {
                lines.add("usque did NOT run: exit ${v.first}, ${tail(verText, 2).ifEmpty { "no output" }}")
                return Result(lines, false)
            }
            lines.add("usque  ${verText.lines().first().take(60)}  (binary executed)")

            val why = StringBuilder()
            val t0 = System.currentTimeMillis()
            val cfg = ensureConfig(ctx, why)
            if (cfg == null) {
                lines.add("WARP device  not registered: $why")
                return Result(lines, false)
            }
            lines.add(String.format(Locale.US, "WARP device  registered in %.1f s",
                (System.currentTimeMillis() - t0) / 1000.0))

            lines.add("QUIC (UDP 443):")
            val quic = probe(ctx, false, cfg, lines)
            if (quic != null) { lines.add("  exit $quic"); ok = true }

            lines.add("HTTP/2 (TCP 443):")
            val h2 = probe(ctx, true, cfg, lines)
            if (h2 != null) { lines.add("  exit $h2"); ok = true }

            lines.add(if (ok) "MASQUE reaches Cloudflare from this phone." else "MASQUE did not reach Cloudflare on either transport.")
        } catch (e: Exception) {
            lines.add("test failed: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            val last = lines.lastOrNull() ?: ""
            val closed = last.startsWith("MASQUE ") || last.startsWith("test failed") ||
                last.startsWith("This phone") || last.startsWith("usque binary") || last.startsWith("WARP device")
            if (!closed) lines.add(if (ok) "MASQUE reaches Cloudflare from this phone." else "The test stopped without reaching Cloudflare.")
        }
        return Result(lines, ok)
    }

    private fun readFully(inp: InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = inp.read(buf, off, buf.size - off)
            if (n < 0) throw java.io.EOFException("closed")
            off += n
        }
    }

    /** Minimal SOCKS5 CONNECT, then TLS on top of it, then one GET. */
    private fun httpsViaSocks(proxyHost: String, proxyPort: Int, host: String, port: Int, path: String): String {
        val s = Socket()
        s.connect(InetSocketAddress(proxyHost, proxyPort), 8000)
        s.soTimeout = 20000
        val out: OutputStream = s.getOutputStream()
        val inp: InputStream = s.getInputStream()

        out.write(byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        val greet = ByteArray(2)
        readFully(inp, greet)
        if (greet[0].toInt() != 0x05 || greet[1].toInt() != 0x00) throw java.io.IOException("SOCKS5 greeting refused")

        val ip = java.net.InetAddress.getByName(host).address
        val req = ByteArray(4 + ip.size + 2)
        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00
        req[3] = if (ip.size == 4) 0x01 else 0x04
        System.arraycopy(ip, 0, req, 4, ip.size)
        req[4 + ip.size] = ((port shr 8) and 0xFF).toByte()
        req[5 + ip.size] = (port and 0xFF).toByte()
        out.write(req)
        out.flush()

        val rep = ByteArray(4)
        readFully(inp, rep)
        if (rep[1].toInt() != 0x00) throw java.io.IOException("SOCKS5 connect refused (code ${rep[1]})")
        val skip = when (rep[3].toInt()) {
            0x01 -> 4 + 2
            0x04 -> 16 + 2
            0x03 -> { val l = ByteArray(1); readFully(inp, l); (l[0].toInt() and 0xFF) + 2 }
            else -> throw java.io.IOException("bad SOCKS5 reply")
        }
        readFully(inp, ByteArray(skip))

        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val ssl = factory.createSocket(s, host, port, true) as SSLSocket
        ssl.soTimeout = 20000
        ssl.startHandshake()
        val reqText = "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: NovaVPN\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        ssl.outputStream.write(reqText.toByteArray())
        ssl.outputStream.flush()
        val body = ssl.inputStream.bufferedReader().readText()
        ssl.close()
        val idx = body.indexOf("\r\n\r\n")
        if (idx < 0) throw java.io.IOException("no HTTP body")
        return body.substring(idx + 4)
    }
}
