package app.satmux

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The VPN against a real relay (make android-lab-connect: a throwaway relay and key for each run).
 * The profile arrives hex-encoded as the instrumentation argument "profile_hex" (adb passes
 * arguments through a shell, which a link's characters don't survive). This app's own traffic stays
 * outside the VPN (its carriers), so traffic through the tunnel comes from the shell, as another
 * app's would.
 */
@RunWith(AndroidJUnit4::class)
class ConnectTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext

    private fun shell(cmd: String): String {
        val pfd = instrumentation.uiAutomation.executeShellCommand(cmd)
        return ParcelFileDescriptor.AutoCloseInputStream(pfd).bufferedReader().use { it.readText() }
    }

    private fun waitFor(seconds: Int, what: String, ok: () -> Boolean) {
        val end = System.currentTimeMillis() + seconds * 1000L
        while (System.currentTimeMillis() < end) {
            if (ok()) return
            Thread.sleep(500)
        }
        throw AssertionError("timed out after $seconds s: $what (status ${TunnelState.status.value}, stats ${TunnelState.stats()})")
    }

    @After
    fun disconnect() {
        context.startService(Intent(context, TunnelService::class.java).setAction(TunnelService.ACTION_DISCONNECT))
        Thread.sleep(1000)
    }

    @Test
    fun connectsAndCarriesTraffic() {
        val hex = InstrumentationRegistry.getArguments().getString("profile_hex")
        assumeTrue("no profile_hex argument", !hex.isNullOrBlank())
        val profile = String(hex!!.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
        assertNull("VPN not allowed (android-lab grant: vpn)", VpnService.prepare(context))
        ProfileStore(context).link = profile
        context.startService(Intent(context, TunnelService::class.java))

        waitFor(90, "connected") { TunnelState.status.value.phase == Phase.CONNECTED }
        waitFor(30, "carriers ready") { (TunnelState.stats()?.carriersReady ?: 0) >= 1 }
        val before = TunnelState.stats()!!

        // a DNS lookup and packets to the internet, through the tunnel
        val ping = shell("ping -c 5 -W 5 one.one.one.one")
        println("ping: $ping")
        assertTrue("DNS lookup through the tunnel failed: $ping", ping.contains("PING one.one.one.one ("))
        val received = Regex("(\\d+) received").find(ping)?.groupValues?.get(1)?.toInt() ?: 0
        assertTrue("no ping answers through the tunnel: $ping", received >= 1)

        // HTTPS, when the image has a client for it
        val curl = shell("sh -c 'command -v curl'").trim()
        if (curl.isNotEmpty()) {
            val code = shell("curl -sS -o /dev/null -m 30 -w %{http_code} https://www.gstatic.com/generate_204").trim()
            println("https: $code")
            assertEquals("HTTPS through the tunnel", "204", code)
        } else {
            println("https: no curl on this image")
        }

        val after = TunnelState.stats()!!
        println("stats: before $before after $after")
        assertTrue("no bytes up through the relay", after.bytesUp > before.bytesUp)
        assertTrue("no bytes down through the relay", after.bytesDown > before.bytesDown)
        assertTrue("carriers: ${after.carriersReady}/${after.carriersWanted}", after.carriersReady >= 1)
    }
}
