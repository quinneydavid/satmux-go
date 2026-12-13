package app.satmux

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VPNTest {
    private val wg = """
        [Interface]
        PrivateKey = test-private-key
        Address = 192.0.2.2/32, fd00::2/128
        DNS = 192.0.2.1
        # comment
        [Peer]
        PublicKey = test-public-key
        Endpoint = vpn.example.com:51820
        AllowedIPs = 0.0.0.0/0, ::/0
    """.trimIndent()

    @Test
    fun readsWireGuardConfig() {
        val c = WireGuardConfig.parse(wg)!!
        assertEquals("WireGuard", c.typeName)
        assertEquals("vpn.example.com", c.server)
        assertEquals(listOf("192.0.2.1"), c.dns)
        assertEquals(listOf("0.0.0.0/0"), c.ipv4AllowedIPs)
        assertTrue(c.carriesEverything)
        assertEquals(listOf("192.0.2.0/24"), c.suggestedReaches)
        assertTrue(WireGuardConfig.looksLikeConfig(wg))
        val awg = WireGuardConfig.parse(wg.replace("DNS = 192.0.2.1", "DNS = 192.0.2.1\nJc = 4\nH1 = 1"))!!
        assertEquals("AmneziaWG", awg.typeName)
        assertNull(WireGuardConfig.parse(wg.replace("PrivateKey", "Key")))
        assertNull(WireGuardConfig.parse("[Interface]\nPrivateKey = x\n"))
        assertEquals("203.0.113.4", WireGuardConfig.parse(wg.replace("vpn.example.com:51820", "203.0.113.4:51820"))!!.server)
        assertEquals("2001:db8::1", WireGuardConfig.parse(wg.replace("vpn.example.com:51820", "[2001:db8::1]:51820"))!!.server)
        assertEquals("Home Wg", WireGuardConfig.niceName("home-wg"))
        assertEquals("Vpn", WireGuardConfig.niceName("vpn.example.com"))
    }

    @Test
    fun prefixes() {
        assertEquals("198.51.100.0/24", IPv4Prefix.parse("198.51.100.77/24").toString())
        assertNull(IPv4Prefix.parse("198.51.100.0/33"))
        assertNull(IPv4Prefix.parse("198.51.100/24"))
        assertTrue(IPv4Prefix.coversEverything(listOf("0.0.0.0/1", "128.0.0.0/1")))
        assertFalse(IPv4Prefix.coversEverything(listOf("0.0.0.0/1")))
        assertEquals(listOf("198.51.100.0/24"), CidrList.parse("198.51.100.1/24", hosts = false))
        assertNull(CidrList.parse("198.51.100.1", hosts = false))
        assertEquals(listOf("192.0.2.53", "2001:db8::53"), CidrList.parse("192.0.2.53, 2001:db8::53", hosts = true))
        assertNull(CidrList.parse("dns.example", hosts = true))
    }

    private fun vpn(id: String, reaches: List<String>, on: Boolean = true) =
        VPNProfile(id, id.replaceFirstChar { it.uppercase() }, "WireGuard", "vpn.example.com", reaches, emptyList(), on, false)

    @Test
    fun routesByLongestPrefix() {
        val home = vpn("home", listOf("198.51.100.0/24"))
        val work = vpn("work", listOf("203.0.113.0/24", "198.51.100.128/25"))
        val off = vpn("off", listOf("192.0.2.0/24"), on = false)
        val all = vpn("all", listOf("0.0.0.0/0")).copy(fullTunnel = true)
        val router = VPNRouter(listOf(home, work, off, all))
        assertEquals("home", router.vpn("198.51.100.5"))
        assertEquals("work", router.vpn("198.51.100.200"))
        assertEquals("work", router.vpn("203.0.113.4"))
        assertNull(router.vpn("192.0.2.9")) // off
        assertNull(router.vpn("8.8.8.8")) // stays with Satmux: "all" reaches everything, only as the exit
        assertEquals(listOf("work", "home"), router.vpnIds)
        val withExit = VPNRouter(listOf(home, all), exit = "all")
        assertEquals("all", withExit.vpn("8.8.8.8"))
        assertEquals("home", withExit.vpn("198.51.100.5"))
    }

    @Test
    fun conflicts() {
        val home = vpn("home", listOf("198.51.100.0/24"))
        val work = vpn("work", listOf("198.51.100.0/24"))
        assertEquals("Home and Work both use 198.51.100.0/24.", VPNRouter.conflict(work, listOf(home))?.message)
        assertNull(VPNRouter.conflict(work, listOf(home.copy(on = false))))
    }

    @Test
    fun summariesAndStorage() {
        val v = VPNProfile.from("id1", "Home", WireGuardConfig.parse(wg)!!)
        assertTrue(v.fullTunnel)
        assertEquals("Reaches everything", v.reachSummary)
        assertEquals("Reaches 198.51.100.0/24 and 1 more", vpn("x", listOf("198.51.100.0/24", "203.0.113.0/24")).reachSummary)
        assertEquals("Reaches nothing", vpn("x", emptyList()).reachSummary)
        assertEquals(v, VPNProfile.fromJson(JSONObject(v.toJson().toString())))
    }

    @Test
    fun localNetworkRoutes() {
        assertEquals(listOf("0.0.0.0/0"), Routes.ipv4(false).map { it.toString() })
        val routes = Routes.ipv4(true, keep = listOf("192.168.1.0/24"))
        fun routed(ip: String) = routes.any { it.contains(IPv4Prefix.parseAddress(ip)!!) }
        assertTrue(routed("8.8.8.8"))
        assertTrue(routed("172.32.0.1"))
        assertFalse(routed("10.1.2.3"))
        assertFalse(routed("172.16.5.5"))
        assertFalse(routed("192.168.2.1"))
        assertFalse(routed("169.254.1.1"))
        assertFalse(routed("239.255.255.250"))
        assertTrue(routed("192.168.1.9")) // a server VPN's range stays in the tunnel
        assertNotNull(routes.find { it.toString() == "192.168.1.0/24" })
        // no overlaps among the computed routes
        val base = Routes.ipv4(true)
        for (a in base) for (b in base) if (a != b) assertFalse("$a $b", a.contains(b))
    }
}
