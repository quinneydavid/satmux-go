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
    }

    @Test
    fun suggestedNames() {
        assertEquals("Firewalla", VPNNaming.suggestedName("k7xq2m9p4v.d.firewalla.example"))
        assertEquals("Office", VPNNaming.suggestedName("office.example.com"))
        assertEquals("VPN", VPNNaming.suggestedName("vpn.example.com"))
        assertEquals("Home VPN", VPNNaming.suggestedName("home.example.net"))
        assertEquals("VPN", VPNNaming.suggestedName("198.51.100.7"))
        assertEquals("VPN", VPNNaming.suggestedName("2001:db8::1"))
        assertEquals("VPN", VPNNaming.suggestedName(null))
        assertEquals("home wg", VPNNaming.suggestedName("office.example.com", "home-wg.conf"))
        assertEquals("Home VPN", VPNNaming.suggestedName("office.example.com", "Home.conf"))
    }

    @Test
    fun namesMayNotEqualAnExitOrAnotherVPN() {
        val exits = listOf("Automatic", "Home", "Singapore", "Parents’ House")
        assertTrue(VPNNaming.isTaken(" home ", exits))
        assertTrue(VPNNaming.isTaken("SINGAPORE", exits))
        assertFalse(VPNNaming.isTaken("Office", exits))
        assertEquals("Home VPN", VPNNaming.free("Home", exits))
        assertEquals("Home VPN 2", VPNNaming.free("Home", exits + "Home VPN"))
        fun vpn(id: String, name: String) = VPNProfile(id, name, "WireGuard", "", listOf("198.51.100.0/24"), emptyList(), true, false)
        val renamed = VPNNaming.renamingClashes(listOf(vpn("a", "Home"), vpn("b", "Office"), vpn("c", "office"), vpn("d", "Tokyo")), exits + "Tokyo")!!
        assertEquals(listOf("Home VPN", "Office", "office VPN", "Tokyo VPN"), renamed.map { it.name })
        assertNull(VPNNaming.renamingClashes(renamed, exits + "Tokyo"))
    }

    @Test
    fun yourVPNsOnHome() {
        val lab = VPNProfile("lab", "Firewalla", "WireGuard", "", listOf("192.0.2.0/24"), emptyList(), true, false)
        val travel = VPNProfile("travel", "Travel", "WireGuard", "", listOf("0.0.0.0/0"), emptyList(), false, true)
        val office = RelayVPN("vpn.example.com", "office", "Office", false, listOf("198.51.100.0/24", "203.0.113.0/25"))
        val away = RelayVPN("vpn.example.com", "full", "Away", true, listOf("0.0.0.0/0"))
        fun rows(connected: Boolean, device: String? = null, server: String? = null, off: Set<String> = emptySet(), exit: ExitChoice = ExitChoice.Automatic) =
            YourVPNs.rows(
                listOf(lab, travel), listOf(office, away), exit, connected, off,
                device?.let { mapOf("lab" to it) } ?: emptyMap(), server?.let { mapOf(office.key to it) } ?: emptyMap(),
            )
        // only VPNs that reach some addresses; off or disconnected: their addresses, dimmed
        val idle = rows(false)
        assertEquals(listOf("Firewalla", "Office"), idle.map { it.name })
        assertEquals(listOf("192.0.2.0/24", "198.51.100.0/24, 203.0.113.0/25"), idle.map { it.detail })
        assertEquals(listOf(YourVPNRow.Tone.SECONDARY, YourVPNRow.Tone.SECONDARY), idle.map { it.tone })
        assertEquals(listOf("Connecting…", "Connecting…"), rows(true).map { it.detail })
        val up = rows(true, "up", "up")
        assertEquals(listOf("192.0.2.0/24", "198.51.100.0/24, 203.0.113.0/25"), up.map { it.detail })
        assertEquals(YourVPNRow.Tone.PRIMARY, up[0].tone)
        val failed = rows(true, "error", "error")
        assertEquals(listOf("Not Reachable", "Not Reachable"), failed.map { it.detail })
        assertEquals(YourVPNRow.Tone.ALERT, failed[1].tone)
        val off = rows(true, server = "up", off = setOf(office.key))
        assertFalse(off[1].on)
        assertEquals(YourVPNRow.Tone.SECONDARY, off[1].tone)
        // the split VPN chosen as the exit carries everything: not a row
        assertEquals(listOf("Office"), rows(true, exit = ExitChoice.Vpn("lab")).map { it.name })
        assertTrue(YourVPNs.rows(listOf(travel), listOf(away), ExitChoice.Automatic, true, emptySet()).isEmpty())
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
        assertEquals(listOf("192.0.2.53", "corp.example"), CidrList.parse("192.0.2.53, Corp.Example.", hosts = true))
        assertNull(CidrList.parse("dns_example", hosts = true))
        assertNull(CidrList.parse("192.0.2", hosts = true))
    }

    @Test
    fun serversAndDomains() {
        val v = vpn("home", listOf("198.51.100.0/24")).copy(dns = listOf("198.51.100.53", "corp.example", "2001:db8::53"))
        assertEquals(listOf("198.51.100.53", "2001:db8::53"), v.dnsServers)
        assertEquals(listOf("corp.example"), v.domains)
    }

    @Test
    fun configAsItRuns() {
        val text = wg.replace("[Peer]", "MTU = 1380\nJc = 4\n[Peer]")
        val c = WireGuardConfig.parse(text)!!
        assertEquals(1380, c.mtu)
        assertEquals("192.0.2.2", c.ownAddress)
        assertEquals(listOf("192.0.2.2" to 32), c.ipv4Addresses)
        val out = WireGuardConfig.rewriting(text, listOf("198.51.100.0/24"), listOf("198.51.100.53"))
        val again = WireGuardConfig.parse(out)!!
        assertEquals(listOf("198.51.100.0/24"), again.allowedIPs)
        assertEquals(listOf("198.51.100.53"), again.dns)
        assertTrue(again.isAmnezia)
        assertTrue(out.contains("Endpoint = vpn.example.com:51820"))
        assertTrue(out.contains("PrivateKey = test-private-key"))
        assertEquals(c.dns, WireGuardConfig.parse(WireGuardConfig.rewriting(text, listOf("0.0.0.0/0"), null))!!.dns)
    }

    private val configs = mapOf(
        "home" to wg.replace("Address = 192.0.2.2/32, fd00::2/128", "Address = 198.51.100.2/32"),
        "work" to wg.replace("Address = 192.0.2.2/32, fd00::2/128", "Address = 203.0.113.2/32"),
        "all" to wg,
    )

    @Test
    fun planRoutesEachVPNAndTheExit() {
        val home = vpn("home", listOf("198.51.100.0/24")).copy(dns = listOf("198.51.100.53", "home.example"))
        val work = vpn("work", listOf("203.0.113.0/24")).copy(dns = listOf("192.0.2.99", "corp.example"))
        val all = vpn("all", listOf("0.0.0.0/0")).copy(fullTunnel = true, dns = listOf("192.0.2.1"))
        val noConfig = vpn("lost", listOf("192.0.2.128/25"))
        val vpns = listOf(home, work, all, noConfig)

        val plan = DeviceVPNPlan.of(vpns, configs::get, ExitChoice.Automatic)
        assertEquals(listOf("home", "work"), plan.entries.map { it.profile.id }) // "all" only as the exit
        assertEquals(listOf("198.51.100.0/24"), WireGuardConfig.parse(plan.entries[0].config)!!.allowedIPs)
        assertEquals("198.51.100.2", plan.entries[0].own)
        // a resolver inside what its VPN reaches serves the device; one outside does not
        assertEquals(listOf("198.51.100.53"), plan.dnsServers)
        assertEquals(
            listOf(DNSRules.Rule(listOf("home.example"), listOf("198.51.100.53")), DNSRules.Rule(listOf("corp.example"), listOf("192.0.2.99"))),
            plan.dnsRules,
        )
        assertEquals(listOf("198.51.100.0/24", "203.0.113.0/24"), plan.keep)
        val json = JSONObject(plan.json("100.64.0.2", 24))
        assertEquals("100.64.0.2", json.getString("address"))
        assertEquals("203.0.113.0/24", json.getJSONArray("vpns").getJSONObject(1).getJSONArray("routes").getString(0))

        val exit = DeviceVPNPlan.of(vpns, configs::get, ExitChoice.Vpn("all"))
        assertEquals("all", exit.exitId)
        val e = exit.entries.first { it.profile.id == "all" }
        assertEquals(listOf("0.0.0.0/0"), e.routes)
        assertEquals(listOf("192.0.2.1"), exit.dnsServers) // the exit's resolvers answer everything
        assertEquals(listOf("198.51.100.0/24", "203.0.113.0/24"), exit.keep)

        // a VPN without its config can't be the exit
        assertNull(DeviceVPNPlan.of(vpns, configs::get, ExitChoice.Vpn("lost")).exitId)
        assertTrue(DeviceVPNPlan.of(emptyList(), configs::get, ExitChoice.Automatic).isEmpty)
    }

    @Test
    fun dnsRulesAndStates() {
        val json = JSONObject(DeviceVPNPlan.dnsJson(listOf("100.64.0.1"), listOf(DNSRules.Rule(listOf("corp.example"), listOf("198.51.100.53")))))
        assertEquals("100.64.0.1", json.getJSONArray("resolvers").getString(0))
        assertEquals("corp.example", json.getJSONArray("rules").getJSONObject(0).getJSONArray("domains").getString(0))
        assertEquals("Connected", DeviceVPNPlan.statusText("carried"))
        assertEquals("Connecting…", DeviceVPNPlan.statusText("connecting"))
        assertEquals("Not Reachable", DeviceVPNPlan.statusText("error"))
        assertNull(DeviceVPNPlan.statusText(null))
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
