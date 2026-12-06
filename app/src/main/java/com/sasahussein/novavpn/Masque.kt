package com.sasahussein.novavpn

import android.content.Context
import android.os.Build
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.util.Locale
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Experimental MASQUE probe.
 *
 * Cloudflare's own 1.1.1.1 app stopped using WireGuard as its default transport in December 2024
 * and moved to MASQUE (HTTP/3 over QUIC on UDP 443, with an HTTP/2 over TCP 443 fallback). On a
 * line that filters WireGuard, that is the difference between working and not.
 *
 * This bundles usque (MIT, https://github.com/Diniboy1123/usque), an open reimplementation of
 * WARP's MASQUE mode, and asks it one question: can this phone reach Cloudflare over MASQUE, over
 * QUIC and over HTTP/2. It never touches the VpnService, so it cannot affect the phone's traffic.
 */
object Masque {

    const val BIN = "libusque.so"
    private const val SOCKS_PORT = 1080
    private const val HOST = "127.0.0.1"

    class Result(val lines: List<String>, val ok: Boolean)

    fun binary(ctx: Context): File = File(ctx.applicationInfo.nativeLibraryDir, BIN)

    fun supportedAbi(): Boolean {
        val abis = if (Build.VERSION.SDK_INT >= 21) Build.SUPPORTED_ABIS else arrayOf(Build.CPU_ABI)
        return abis.any { it == "arm64-v8a" }
    }

    private fun workDir(ctx: Context): File {
        val d = File(ctx.filesDir, "usque")
        if (!d.exists()) d.mkdirs()
        return d
    }

    private fun pb(ctx: Context, vararg args: String): ProcessBuilder {
        val bin = binary(ctx)
        val b = ProcessBuilder(listOf(bin.absolutePath) + args)
        b.directory(workDir(ctx))
        b.environment()["TMPDIR"] = ctx.cacheDir.absolutePath
        b.environment()["HOME"] = workDir(ctx).absolutePath
        b.environment()["LD_LIBRARY_PATH"] = ctx.applicationInfo.nativeLibraryDir
        return b
    }

    /** Runs a one-shot subcommand and returns exit code plus the last of its output. */
    private fun runOnce(ctx: Context, timeoutMs: Long, vararg args: String): Triple<Int, String, String> {
        val p = pb(ctx, *args).start()
        // usque asks for a terminal on some commands; with a closed stdin it fails fast instead of hanging.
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

    /**
     * Starts the SOCKS5 proxy and asks for one HTTPS page through it. Returns the exit address
     * Cloudflare reports, which is the only honest proof that traffic left through the tunnel.
     */
    private fun probe(ctx: Context, http2: Boolean, cfg: File, log: MutableList<String>): String? {
        val args = ArrayList<String>()
        args.add("socks")
        args.add("-c"); args.add(cfg.absolutePath)
        args.add("-b"); args.add(HOST)
        args.add("-p"); args.add(SOCKS_PORT.toString())
        if (http2) args.add("--http2")

        val p = try { pb(ctx, *args.toList().toTypedArray()).start() } catch (e: Exception) {
            log.add("  could not start usque: ${e.message}")
            return null
        }
        try { p.outputStream.close() } catch (_: Exception) { }
        val err = StringBuilder()
        val out = StringBuilder()
        drain(p.errorStream, err)
        drain(p.inputStream, out)
        try {
            if (!waitForPort(SOCKS_PORT, 25000)) {
                log.add("  proxy did not open on $HOST:$SOCKS_PORT")
                val e = tail(err.toString())
                if (e.isNotEmpty()) log.add("  usque said: $e")
                return null
            }
            return try {
                val body = httpsViaSocks(HOST, SOCKS_PORT, "1.1.1.1", 443, "/cdn-cgi/trace")
                val ip = body.lineSequence().firstOrNull { it.startsWith("ip=") }?.removePrefix("ip=")?.trim()
                val loc = body.lineSequence().firstOrNull { it.startsWith("loc=") }?.removePrefix("loc=")?.trim()
                val warp = body.lineSequence().firstOrNull { it.startsWith("warp=") }?.removePrefix("warp=")?.trim()
                if (ip == null) {
                    log.add("  proxy answered but no exit address came back")
                    null
                } else "$ip  ${loc ?: "?"}  warp ${warp ?: "?"}"
            } catch (e: Exception) {
                log.add("  request through the proxy failed: ${e.message ?: e.javaClass.simpleName}")
                val e2 = tail(err.toString())
                if (e2.isNotEmpty()) log.add("  usque said: $e2")
                null
            }
        } finally {
            p.destroy()
        }
    }

    private fun waitForPort(port: Int, budgetMs: Long): Boolean {
        val end = System.currentTimeMillis() + budgetMs
        while (System.currentTimeMillis() < end) {
            try {
                Socket().use { it.connect(InetSocketAddress(HOST, port), 400) }
                return true
            } catch (_: Exception) {
                Thread.sleep(300)
            }
        }
        return false
    }

    fun run(ctx: Context, lines: MutableList<String> = ArrayList()): Result {
        var ok = false
        try {
            lines.add("Phone ABI  ${Build.SUPPORTED_ABIS.joinToString(", ")}")
            val bin = binary(ctx)
            if (!supportedAbi()) {
                lines.add("This phone is 32-bit. The MASQUE test needs a 64-bit ARM phone, so it cannot run here.")
                return Result(lines, false)
            }
            if (!bin.exists()) {
                lines.add("usque binary missing from the install (${bin.absolutePath}).")
                return Result(lines, false)
            }

            val v = runOnce(ctx, 8000, "version")
            val verText = (v.second + v.third).trim()
            if (v.first != 0 || verText.isEmpty()) {
                lines.add("usque did NOT run: exit ${v.first}, ${tail(verText, 2).ifEmpty { "no output" }}")
                return Result(lines, false)
            }
            lines.add("usque  ${verText.lines().first().take(60)}  (binary executed)")

            val cfg = File(workDir(ctx), "config.json")
            if (!cfg.exists()) {
                lines.add("registering a WARP device (up to 45 s)\u2026")
                val t0 = System.currentTimeMillis()
                // -a accepts Cloudflare's terms: without it usque waits on a terminal prompt and never returns.
                val r = runOnce(ctx, 45000, "register", "-a", "-n", "NovaVPN", "-c", cfg.absolutePath)
                val secs = (System.currentTimeMillis() - t0) / 1000.0
                if (r.first != 0 || !cfg.exists()) {
                    lines.add(String.format(Locale.US, "registration failed after %.1f s, exit %d", secs, r.first))
                    val msg = tail(r.second + r.third, 3)
                    lines.add("  usque said: " + msg.ifEmpty { "nothing" })
                    return Result(lines, false)
                }
                lines.add(String.format(Locale.US, "WARP device  registered in %.1f s", secs))
            } else {
                lines.add("WARP device  already registered")
            }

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
            if (lines.isEmpty() || !(lines.last().startsWith("MASQUE ") || lines.last().startsWith("test failed") ||
                        lines.last().startsWith("This phone") || lines.last().startsWith("usque binary"))) {
                lines.add(if (ok) "MASQUE reaches Cloudflare from this phone." else "The test stopped without reaching Cloudflare.")
            }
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
        val reqText = "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: NovaVPN-test\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        ssl.outputStream.write(reqText.toByteArray())
        ssl.outputStream.flush()
        val body = ssl.inputStream.bufferedReader().readText()
        ssl.close()
        val idx = body.indexOf("\r\n\r\n")
        if (idx < 0) throw java.io.IOException("no HTTP body")
        return body.substring(idx + 4)
    }
}
