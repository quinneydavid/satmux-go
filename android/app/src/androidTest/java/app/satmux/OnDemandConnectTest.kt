package app.satmux

import android.Manifest
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Connect On Demand against a real relay (make android-lab-connect): the emulator's Wi-Fi is
 * trusted, so Satmux stays off there, connects when Wi-Fi goes off (mobile data), and disconnects
 * when it comes back. Without a Wi-Fi network: On Mobile Data and the pause after a hand disconnect.
 */
@RunWith(AndroidJUnit4::class)
class OnDemandConnectTest {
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
        throw AssertionError("timed out after $seconds s: $what (status ${TunnelState.status.value}, network ${OnDemand.current(context)})")
    }

    private fun seen(seconds: Int, ok: () -> Boolean): Boolean {
        val end = System.currentTimeMillis() + seconds * 1000L
        while (System.currentTimeMillis() < end) {
            if (ok()) return true
            Thread.sleep(500)
        }
        return false
    }

    private fun wifi(on: Boolean) {
        shell("svc wifi ${if (on) "enable" else "disable"}")
    }

    @After
    fun restore() {
        ProfileStore(context).onDemand = OnDemandSettings()
        OnDemand.sync(context)
        wifi(true)
        context.startService(Intent(context, TunnelService::class.java).setAction(TunnelService.ACTION_DISCONNECT))
        Thread.sleep(1000)
    }

    @Test
    fun trustedWiFiAndMobileData() {
        val hex = InstrumentationRegistry.getArguments().getString("profile_hex")
        assumeTrue("no profile_hex argument", !hex.isNullOrBlank())
        val profile = String(hex!!.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
        assertNull("VPN not allowed (android-lab grant: vpn)", VpnService.prepare(context))
        instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.ACCESS_FINE_LOCATION)
        instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.ACCESS_COARSE_LOCATION)
        shell("cmd location set-location-enabled true")

        val store = ProfileStore(context)
        store.link = profile
        store.onDemandPaused = false
        store.onDemandBypass = null
        wifi(true)
        OnDemand.start(context)
        if (!seen(30) { (OnDemand.current(context) as? NetworkKind.WiFi)?.ssid != null }) {
            mobileDataOnly(store)
            return
        }
        val ssid = (OnDemand.current(context) as NetworkKind.WiFi).ssid!!
        println("wifi: $ssid")
        store.onDemand = OnDemandSettings(on = true, trusted = listOf(ssid), mobileData = true)
        OnDemand.check(context, force = true)
        Thread.sleep(8000)
        assertEquals("connected on a trusted network", Phase.DISCONNECTED, TunnelState.status.value.phase)

        wifi(false)
        waitFor(60, "on mobile data") { OnDemand.current(context) == NetworkKind.Cellular }
        waitFor(90, "connected on mobile data") { TunnelState.status.value.phase == Phase.CONNECTED }
        waitFor(30, "carriers ready") { (TunnelState.stats()?.carriersReady ?: 0) >= 1 }

        wifi(true)
        waitFor(90, "disconnected on the trusted network") { TunnelState.status.value.phase == Phase.DISCONNECTED }
    }

    /** No Wi-Fi network here (the lab's emulator): On Mobile Data off, on, off, and the pause. */
    private fun mobileDataOnly(store: ProfileStore) {
        println("wifi: none, mobile data only")
        waitFor(30, "on mobile data") { OnDemand.current(context) == NetworkKind.Cellular }
        store.onDemand = OnDemandSettings(on = true, mobileData = false)
        OnDemand.check(context, force = true)
        Thread.sleep(8000)
        assertEquals("connected with On Mobile Data off", Phase.DISCONNECTED, TunnelState.status.value.phase)

        store.onDemand = OnDemandSettings(on = true, mobileData = true)
        OnDemand.check(context, force = true)
        waitFor(90, "connected on mobile data") { TunnelState.status.value.phase == Phase.CONNECTED }
        waitFor(30, "carriers ready") { (TunnelState.stats()?.carriersReady ?: 0) >= 1 }

        // a hand disconnect pauses it until the next Connect
        store.onDemandPaused = true
        TunnelService.disconnect(context)
        waitFor(30, "disconnected by hand") { TunnelState.status.value.phase == Phase.DISCONNECTED }
        OnDemand.check(context, force = true)
        Thread.sleep(5000)
        assertEquals("connected while paused", Phase.DISCONNECTED, TunnelState.status.value.phase)

        store.onDemandPaused = false
        OnDemand.check(context, force = true)
        waitFor(90, "connected again") { TunnelState.status.value.phase == Phase.CONNECTED }
        store.onDemand = OnDemandSettings(on = true, mobileData = false)
        OnDemand.check(context, force = true)
        waitFor(30, "disconnected with On Mobile Data off") { TunnelState.status.value.phase == Phase.DISCONNECTED }
    }
}
