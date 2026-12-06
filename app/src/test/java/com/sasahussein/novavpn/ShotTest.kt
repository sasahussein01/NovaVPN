package com.sasahussein.novavpn

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.view.LayoutInflater
import android.view.View
import android.widget.ImageView
import android.widget.TextView
import androidx.appcompat.view.ContextThemeWrapper
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.io.FileOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], qualifiers = "w360dp-h800dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ShotTest {

    private fun render(connected: Boolean, out: String) {
        val ctx = ContextThemeWrapper(RuntimeEnvironment.getApplication(), R.style.Theme_NovaVPN)
        val v: View = LayoutInflater.from(ctx).inflate(R.layout.activity_main, null)
        if (connected) {
            v.findViewById<View>(R.id.core).setBackgroundResource(R.drawable.core_on)
            v.findViewById<View>(R.id.ring).setBackgroundResource(R.drawable.ring_on)
            v.findViewById<View>(R.id.glow).alpha = 1f
            v.findViewById<ImageView>(R.id.iconPower).setColorFilter(0xFF04140E.toInt())
            v.findViewById<TextView>(R.id.tvStatus).text = "Connected"
            v.findViewById<TextView>(R.id.tvIp).text = "IP  104.28.201.155"
            v.findViewById<TextView>(R.id.tvDown).text = "42.6"
            v.findViewById<TextView>(R.id.tvUp).text = "6.1"
            v.findViewById<TextView>(R.id.tvHandshake).text = "4s"
            v.findViewById<TextView>(R.id.tvSession).text = "SESSION 01:24  ·  3.8 MB"
        } else {
            v.findViewById<TextView>(R.id.tvIp).text = "IP  not connected"
        }
        val w = 1080
        val h = 2400
        v.measure(View.MeasureSpec.makeMeasureSpec(w, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(h, View.MeasureSpec.EXACTLY))
        v.layout(0, 0, w, h)
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val c = Canvas(bmp)
        c.drawColor(Color.BLACK)
        v.draw(c)
        File("/downloads/shots").mkdirs()
        FileOutputStream(out).use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test
    fun mainDisconnected() = render(false, "/downloads/shots/main_disconnected.png")

    @Test
    fun mainConnected() = render(true, "/downloads/shots/main_connected.png")

    @Test
    fun locationSheet() {
        val ctx = ContextThemeWrapper(RuntimeEnvironment.getApplication(), R.style.Theme_NovaVPN)
        val sheet: View = LayoutInflater.from(ctx).inflate(R.layout.sheet_locations, null)
        val list = sheet.findViewById<android.widget.LinearLayout>(R.id.list)
        val real = listOf(
            Triple("\u26A1", "Fastest (auto)", "Auto \u00B7 Cloudflare edge"),
            Triple("\uD83C\uDDF3\uD83C\uDDF1", "Netherlands", "Amsterdam \u00B7 verified")
        )
        for (r in real) {
            val row = LayoutInflater.from(ctx).inflate(R.layout.item_location, list, false)
            row.findViewById<TextView>(R.id.flag).text = r.first
            row.findViewById<TextView>(R.id.name).text = r.second
            row.findViewById<TextView>(R.id.sub).text = r.third
            row.findViewById<TextView>(R.id.ping).text = if (r.second.startsWith("Fastest")) "AUTO" else "148 ms"
            list.addView(row)
        }
        val w = 1080
        val h = 1300
        sheet.measure(View.MeasureSpec.makeMeasureSpec(w, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(h, View.MeasureSpec.AT_MOST))
        sheet.layout(0, 0, w, sheet.measuredHeight)
        val bmp = Bitmap.createBitmap(w, sheet.measuredHeight, Bitmap.Config.ARGB_8888)
        val c = Canvas(bmp)
        c.drawColor(Color.parseColor("#070B12"))
        sheet.draw(c)
        FileOutputStream("/downloads/shots/sheet_locations.png").use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test
    fun settingsSheet() {
        val ctx = ContextThemeWrapper(RuntimeEnvironment.getApplication(), R.style.Theme_NovaVPN)
        val sheet: View = LayoutInflater.from(ctx).inflate(R.layout.sheet_settings, null)
        sheet.findViewById<TextView>(R.id.tvVersion).text = "Nova VPN 1.2.0 \u00B7 WireGuard + MASQUE"
        val chk = sheet.findViewById<TextView>(R.id.tvCheck)
        chk.visibility = View.VISIBLE
        chk.text = "IPv4 exit  104.28.233.155  US  warp on\n" +
            "IPv6 exit  2a09:bac5:63be:17c8::1d1  US  warp on\n" +
            "DNS 1.1.1.1  answered by 172.71.178.34"
        val mq = sheet.findViewById<TextView>(R.id.tvMasque)
        mq.visibility = View.VISIBLE
        mq.text = "Phone ABI  arm64-v8a, armeabi-v7a, armeabi\n" +
            "usque  usque version: v4.2.1  (binary executed)\n" +
            "WARP device  registered in 2.4 s\n" +
            "QUIC (UDP 443):\n" +
            "  exit 104.28.233.155  US  warp on\n" +
            "HTTP/2 (TCP 443):\n" +
            "  exit 104.28.233.155  US  warp on\n" +
            "MASQUE reaches Cloudflare from this phone."
        val w = 1080
        sheet.measure(View.MeasureSpec.makeMeasureSpec(w, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(2400, View.MeasureSpec.AT_MOST))
        sheet.layout(0, 0, w, sheet.measuredHeight)
        val bmp = Bitmap.createBitmap(w, sheet.measuredHeight, Bitmap.Config.ARGB_8888)
        val c = Canvas(bmp)
        c.drawColor(Color.parseColor("#070B12"))
        sheet.draw(c)
        FileOutputStream("/downloads/shots/sheet_settings.png").use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test
    fun consentSheet() {
        val ctx = ContextThemeWrapper(RuntimeEnvironment.getApplication(), R.style.Theme_NovaVPN)
        val sheet: View = LayoutInflater.from(ctx).inflate(R.layout.sheet_consent, null)
        val w = 1080
        sheet.measure(View.MeasureSpec.makeMeasureSpec(w, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(2400, View.MeasureSpec.AT_MOST))
        sheet.layout(0, 0, w, sheet.measuredHeight)
        val bmp = Bitmap.createBitmap(w, sheet.measuredHeight, Bitmap.Config.ARGB_8888)
        val c = Canvas(bmp)
        c.drawColor(Color.parseColor("#070B12"))
        sheet.draw(c)
        FileOutputStream("/downloads/shots/sheet_consent.png").use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
