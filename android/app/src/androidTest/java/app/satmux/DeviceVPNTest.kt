package app.satmux

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.satmux.core.SatmuxCore
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A VPN on this device next to Satmux (make android-lab-connect): the throwaway relay's machine
 * also runs a WireGuard server (kernel WireGuard, a key made for each run) whose network is
 * 198.51.100.0/24; its client config arrives hex-encoded as "vpn_hex". Pings from the shell to the
 * server's tunnel address must go through amneziawg-go in the app, the rest through the relay.
 */
@RunWith(AndroidJUnit4::class)
class DeviceVPNTest {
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
        throw AssertionError("timed out after $seconds s: $what (status ${TunnelState.status.value}, vpns ${TunnelState.server.value.deviceVPNStates})")
    }

    private fun arg(name: String): String? =
        InstrumentationRegistry.getArguments().getString(name)?.takeIf { it.isNotBlank() }
            ?.let { hex -> String(hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()) }

    @After
    fun cleanUp() {
        context.startService(Intent(context, TunnelService::class.java).setAction(TunnelService.ACTION_DISCONNECT))
        Thread.sleep(1000)
        val store = ProfileStore(context)
        store.setVPNConfig("lab", null)
        store.vpns = emptyList()
    }

    @Test
    fun reachesTheVPNsNetworkThroughIt() {
        val profile = arg("profile_hex")
        val config = arg("vpn_hex")
        assumeTrue("no profile_hex / vpn_hex argument", profile != null && config != null)
        assertNull("VPN not allowed (android-lab grant: vpn)", VpnService.prepare(context))
        assertTrue("amneziawg-go not loaded (libsatmuxawg.so)", SatmuxCore.awgAvailable())
        assertTrue("built without VPNs on this device", BuildConfig.DEVICE_VPNS)

        val parsed = WireGuardConfig.parse(config!!)!!
        val store = ProfileStore(context)
        store.link = profile
        store.setExit(ExitChoice.Automatic)
        store.vpns = listOf(VPNProfile.from("lab", "Lab", parsed).copy(reaches = listOf("198.51.100.0/24"), dns = emptyList()))
        store.setVPNConfig("lab", config)

        // stored sealed (Android Keystore), opens again
        val raw = context.getSharedPreferences("satmux-vpn-configs", Context.MODE_PRIVATE).getString("lab", null)!!
        assertTrue("config stored in plain text", Sealer.isSealed(raw) && !raw.contains("PrivateKey"))
        assertEquals(config, store.vpnConfig("lab"))

        context.startService(Intent(context, TunnelService::class.java))
        waitFor(90, "connected") { TunnelState.status.value.phase == Phase.CONNECTED }
        waitFor(30, "carriers ready") { (TunnelState.stats()?.carriersReady ?: 0) >= 1 }
        val before = TunnelState.stats()!!

        val ping = shell("ping -c 5 -W 5 198.51.100.1")
        println("ping vpn: $ping")
        val received = Regex("(\\d+) received").find(ping)?.groupValues?.get(1)?.toInt() ?: 0
        assertTrue("no ping answers from the VPN's server: $ping", received >= 1)
        waitFor(10, "VPN up") { TunnelState.server.value.deviceVPNStates["lab"] in setOf("up", "carried") }
        println("vpn state: ${TunnelState.server.value.deviceVPNStates}")

        // the rest still goes through the relay
        val other = shell("ping -c 3 -W 5 one.one.one.one")
        println("ping other: $other")
        assertTrue("no answers through the relay: $other", (Regex("(\\d+) received").find(other)?.groupValues?.get(1)?.toInt() ?: 0) >= 1)
        val after = TunnelState.stats()!!
        assertTrue("nothing went through the relay", after.bytesUp > before.bytesUp)
    }
}
