package com.sasahussein.novavpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

/** State for the DNS-only engine, read by the screen. */
object DnsEngine {
    @Volatile var up = false
    @Volatile var detail = ""
    @Volatile var queries = 0L
    @Volatile var lastAnswer = ""

    fun reset() { up = false; detail = ""; queries = 0; lastAnswer = "" }
}

/**
 * DNS-only engine.
 *
 * A tunnel with no routes except the resolver address: every other packet on the phone goes out
 * over the normal network at full speed. Only DNS queries are taken, and they are answered through
 * Cloudflare over HTTPS (DoH on 443), which a network cannot silently rewrite the way it can
 * rewrite plain port 53.
 *
 * What this fixes: a block that lives in the carrier's resolver, which is what Roblox in Egypt
 * turned out to be. What it cannot fix: anything decided by the address he connects from, because
 * his real address never changes here.
 */
class DnsOnlyService : VpnService() {

    companion object {
        const val ACTION_START = "com.sasahussein.novavpn.DNS_START"
        const val ACTION_STOP = "com.sasahussein.novavpn.DNS_STOP"
        private const val TUN_ADDR = "10.111.222.2"
        private const val DNS_V4 = "10.111.222.3"
        private const val MTU = 9000
        private const val DOH = "https://1.1.1.1/dns-query"

        fun start(ctx: Context) {
            ctx.startService(Intent(ctx, DnsOnlyService::class.java).setAction(ACTION_START))
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, DnsOnlyService::class.java).setAction(ACTION_STOP))
        }
    }

    @Volatile private var running = false
    private var tun: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    private val pool = Executors.newFixedThreadPool(4)
    private val writeLock = Any()
    private val counter = AtomicLong(0)
    private val failures = AtomicLong(0)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { shutdown(); return START_NOT_STICKY }
        if (running) return START_STICKY
        DnsEngine.reset()
        val b = Builder()
        b.setSession("Nova VPN \u00B7 DNS")
        b.addAddress(TUN_ADDR, 32)
        b.addRoute(DNS_V4, 32)
        b.addDnsServer(DNS_V4)
        b.setMtu(MTU)
        // Only the resolver address is routed, so nothing else on the phone goes through us.
        val fd = try { b.establish() } catch (e: Exception) { null }
        if (fd == null) {
            DnsEngine.detail = "Android refused the DNS interface"
            DnsEngine.up = false
            stopSelf()
            return START_NOT_STICKY
        }
        tun = fd
        running = true
        DnsEngine.up = true
        DnsEngine.detail = "DNS through Cloudflare"
        reader = Thread { pump(fd) }.also { it.isDaemon = true; it.start() }
        return START_STICKY
    }

    private fun pump(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val out = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(MTU)
        while (running) {
            val n = try { input.read(buf) } catch (e: Exception) { break }
            if (n <= 0) continue
            if (n < 29) continue
            val version = (buf[0].toInt() and 0xF0) shr 4
            if (version != 4) continue
            val ihl = (buf[0].toInt() and 0x0F) * 4
            if (ihl < 20 || n < ihl + 8) continue
            if ((buf[9].toInt() and 0xFF) != 17) continue
            val sport = ((buf[ihl].toInt() and 0xFF) shl 8) or (buf[ihl + 1].toInt() and 0xFF)
            val udpLen = ((buf[ihl + 4].toInt() and 0xFF) shl 8) or (buf[ihl + 5].toInt() and 0xFF)
            if (udpLen < 8 || ihl + udpLen > n) continue
            val query = buf.copyOfRange(ihl + 8, ihl + udpLen)
            val srcIp = buf.copyOfRange(12, 16)
            val dstIp = buf.copyOfRange(16, 20)
            pool.execute {
                val answer = doh(query) ?: udp(query)
                if (answer == null) {
                    // If Cloudflare stops answering, do not leave the phone with a resolver that
                    // answers nothing: take the interface down and say so.
                    if (failures.incrementAndGet() >= 5) {
                        DnsEngine.detail = "Cloudflare stopped answering DNS \u2014 turned the DNS tunnel off"
                        shutdown()
                    }
                    return@execute
                }
                failures.set(0)
                if (answer.size > MTU - 28) return@execute
                val packet = buildReply(srcIp, dstIp, sport, answer)
                synchronized(writeLock) {
                    try { out.write(packet) } catch (_: Exception) { }
                }
                DnsEngine.queries = counter.incrementAndGet()
                DnsEngine.lastAnswer = "answered " + (System.currentTimeMillis() / 1000 % 86400 / 60) + "m"
            }
        }
    }

    /** DNS over HTTPS: the answer cannot be rewritten by the network the way plain 53 can. */
    private fun doh(query: ByteArray): ByteArray? = try {
        val c = URL(DOH).openConnection() as HttpURLConnection
        c.requestMethod = "POST"
        c.connectTimeout = 6000
        c.readTimeout = 6000
        c.doOutput = true
        c.setRequestProperty("Content-Type", "application/dns-message")
        c.setRequestProperty("Accept", "application/dns-message")
        c.outputStream.write(query)
        val body = c.inputStream.readBytes()
        if (c.responseCode == 200 && body.isNotEmpty()) body else null
    } catch (_: Exception) { null }

    /** Plain UDP fallback, in case 443 to Cloudflare is blocked. */
    private fun udp(query: ByteArray): ByteArray? = try {
        java.net.DatagramSocket().use { s ->
            s.soTimeout = 5000
            s.send(java.net.DatagramPacket(query, query.size, java.net.InetAddress.getByName("1.1.1.1"), 53))
            val buf = ByteArray(4096)
            val r = java.net.DatagramPacket(buf, buf.size)
            s.receive(r)
            buf.copyOf(r.length)
        }
    } catch (_: Exception) { null }

    /** Wrap the answer in an IPv4/UDP packet with the addresses and ports swapped. */
    private fun buildReply(srcIp: ByteArray, dstIp: ByteArray, dport: Int, payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val p = ByteArray(total)
        p[0] = 0x45
        p[1] = 0
        p[2] = ((total shr 8) and 0xFF).toByte()
        p[3] = (total and 0xFF).toByte()
        p[4] = 0; p[5] = 0
        p[6] = 0; p[7] = 0
        p[8] = 64
        p[9] = 17
        p[10] = 0; p[11] = 0
        System.arraycopy(dstIp, 0, p, 12, 4)   // from the resolver address
        System.arraycopy(srcIp, 0, p, 16, 4)   // to the phone
        var sum = 0
        var i = 0
        while (i < 20) {
            sum += ((p[i].toInt() and 0xFF) shl 8) or (p[i + 1].toInt() and 0xFF)
            i += 2
        }
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val ck = sum.inv() and 0xFFFF
        p[10] = ((ck shr 8) and 0xFF).toByte()
        p[11] = (ck and 0xFF).toByte()
        val udpLen = 8 + payload.size
        p[20] = ((53 shr 8) and 0xFF).toByte()
        p[21] = (53 and 0xFF).toByte()
        p[22] = ((dport shr 8) and 0xFF).toByte()
        p[23] = (dport and 0xFF).toByte()
        p[24] = ((udpLen shr 8) and 0xFF).toByte()
        p[25] = (udpLen and 0xFF).toByte()
        p[26] = 0; p[27] = 0   // no checksum: allowed for IPv4 UDP
        System.arraycopy(payload, 0, p, 28, payload.size)
        return p
    }

    private fun shutdown() {
        running = false
        DnsEngine.up = false
        try { tun?.close() } catch (_: Exception) { }
        tun = null
        try { pool.shutdownNow() } catch (_: Exception) { }
        stopSelf()
    }

    override fun onRevoke() {
        DnsEngine.detail = "Android closed the DNS interface"
        shutdown()
        super.onRevoke()
    }

    override fun onDestroy() {
        running = false
        DnsEngine.up = false
        try { tun?.close() } catch (_: Exception) { }
        super.onDestroy()
    }
}
