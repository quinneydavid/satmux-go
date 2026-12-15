package app.satmux

import app.satmux.OnDemandAction.CONNECT
import app.satmux.OnDemandAction.DISCONNECT
import app.satmux.OnDemandAction.NONE
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OnDemandTest {
    private val on = OnDemandSettings(on = true)
    private val home = NetworkKind.WiFi("Home")
    private val cafe = NetworkKind.WiFi("Cafe")
    private val unknown = NetworkKind.WiFi(null)

    private fun decide(s: OnDemandSettings, n: NetworkKind, paused: Boolean = false, bypass: String? = null) =
        OnDemandRules.decide(s, n, paused, bypass)

    @Test
    fun offDoesNothing() {
        val off = OnDemandSettings(on = false, trusted = listOf("Home"), mobileData = false)
        listOf(home, cafe, NetworkKind.Cellular, NetworkKind.Other, NetworkKind.None).forEach { assertEquals(NONE, decide(off, it)) }
    }

    @Test
    fun noNetworksListedConnectsEverywhere() {
        val s = on
        assertEquals(CONNECT, decide(s, home))
        assertEquals(CONNECT, decide(s, cafe))
        assertEquals(CONNECT, decide(s, unknown))
        assertEquals(CONNECT, decide(s, NetworkKind.Cellular))
        assertEquals(CONNECT, decide(s, NetworkKind.Other))
        assertEquals(NONE, decide(s, NetworkKind.None))
    }

    @Test
    fun trustedNetworksStayOff() {
        val s = on.copy(trusted = listOf("Home", "Office"))
        assertEquals(DISCONNECT, decide(s, home))
        assertEquals(DISCONNECT, decide(s, NetworkKind.WiFi("Office")))
        assertEquals(CONNECT, decide(s, cafe))
        assertEquals(CONNECT, decide(s, NetworkKind.WiFi("home"))) // names match exactly
        assertEquals(CONNECT, decide(s, unknown)) // a name that can't be read is not trusted
        assertEquals(CONNECT, decide(s, NetworkKind.Cellular))
    }

    @Test
    fun mobileDataOff() {
        val s = on.copy(mobileData = false)
        assertEquals(DISCONNECT, decide(s, NetworkKind.Cellular))
        assertEquals(CONNECT, decide(s, cafe))
    }

    @Test
    fun pausedUntilNextConnect() {
        val s = on.copy(trusted = listOf("Home"))
        assertEquals(NONE, decide(s, cafe, paused = true))
        assertEquals(NONE, decide(s, home, paused = true))
    }

    @Test
    fun useWithoutSatmuxSkipsThatNetwork() {
        assertEquals(DISCONNECT, decide(on, cafe, bypass = "wifi:Cafe"))
        assertEquals(CONNECT, decide(on, home, bypass = "wifi:Cafe"))
        assertEquals(DISCONNECT, decide(on, NetworkKind.Cellular, bypass = "cellular"))
        assertEquals(CONNECT, decide(on, NetworkKind.Cellular, bypass = "wifi:Cafe"))
        assertEquals(DISCONNECT, decide(on, unknown, bypass = "wifi"))
    }

    @Test
    fun networkIds() {
        assertEquals("wifi:Home", home.id)
        assertEquals("wifi", unknown.id)
        assertEquals("cellular", NetworkKind.Cellular.id)
        assertEquals("other", NetworkKind.Other.id)
        assertEquals("none", NetworkKind.None.id)
    }

    @Test
    fun readsSsid() {
        assertEquals("Home", OnDemandRules.ssid("\"Home\""))
        assertEquals("Café 5G", OnDemandRules.ssid("\"Café 5G\""))
        assertEquals("deadbeef", OnDemandRules.ssid("deadbeef")) // not UTF-8: Android gives hex
        assertNull(OnDemandRules.ssid("<unknown ssid>"))
        assertNull(OnDemandRules.ssid("\"\""))
        assertNull(OnDemandRules.ssid(""))
        assertNull(OnDemandRules.ssid(null))
    }

    @Test
    fun cleansNames() {
        assertEquals(listOf("Home", "Office"), OnDemandSettings.clean(listOf(" Home ", "", "Office", "Home", "  ")))
    }
}
