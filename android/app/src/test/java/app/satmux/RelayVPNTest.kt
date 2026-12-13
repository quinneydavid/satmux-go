package app.satmux

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayVPNTest {
    private val vpns = listOf(
        RelayVPN("home.example", "office", "Office", false, listOf("198.51.100.0/24")),
        RelayVPN("home.example", "nl", "Home NL", true, listOf("0.0.0.0/0")),
        RelayVPN("home.example", "lab", "Lab", false, listOf("203.0.113.0/24")),
        RelayVPN("parents.example", "cam", "Cameras", false, listOf("203.0.113.128/25")),
    )

    @Test
    fun selectionForTheConnectedServer() {
        val s = RelayVPNSelection.of(vpns, "HOME.example", ExitChoice.RelayVpn("home.example~nl"), setOf("home.example~lab"))!!
        assertEquals("nl", s.exit)
        assertEquals(listOf("office"), s.on)
        assertEquals("""{"exit":"nl","on":["office"]}""", s.body)
        val none = RelayVPNSelection.of(vpns, "home.example", ExitChoice.Automatic, emptySet())!!
        assertEquals("""{"exit":null,"on":["office","lab"]}""", none.body)
        // another server's VPN as the exit is not this server's business
        assertNull(RelayVPNSelection.of(vpns, "home.example", ExitChoice.RelayVpn("parents.example~cam"), emptySet())!!.exit)
        assertNull(RelayVPNSelection.of(vpns, "other.example", ExitChoice.Automatic, emptySet()))
    }

    @Test
    fun supportFromStatus() {
        assertEquals(true, RelayVPNSelection.supported(200))
        assertEquals(false, RelayVPNSelection.supported(404))
        assertEquals(false, RelayVPNSelection.supported(501))
        assertNull(RelayVPNSelection.supported(503))
        assertNull(RelayVPNSelection.supported(null))
    }

    @Test
    fun readsDocument() {
        val doc = RelayVPNDocument.parse(
            """{"vpns":[{"id":"office","label":"Office","cidrs":["198.51.100.0/24"],"dns":["198.51.100.53"],
               "domains":["corp.example"],"state":"up"},
              {"id":"nl","label":"Home NL","exit":true,"cidrs":["0.0.0.0/0"],"dns":["192.0.2.53"],"state":"connecting"},
              {"id":"lab"}],
              "exit":"nl","on":["office"],
              "overlaps":[{"a":"office","b":"lab","cidr_a":"198.51.100.0/24","cidr_b":"198.51.100.0/25"}]}""",
        )!!
        assertEquals(3, doc.vpns.size)
        assertEquals("lab", doc.vpns[2].label)
        assertEquals("connecting", doc.vpns[2].state)
        assertEquals("nl", doc.exit)
        assertEquals("Office and lab both use 198.51.100.0/25.", doc.overlapMessage)
        val rules = doc.dnsRules
        assertEquals(listOf("192.0.2.53"), rules.exitServers)
        assertEquals(listOf("198.51.100.53"), rules.servers("www.Corp.Example."))
        assertNull(rules.servers("example.org"))
        assertFalse(rules.isEmpty)
        val empty = RelayVPNDocument.parse("""{"exit":null}""")!!
        assertNull(empty.exit)
        assertTrue(empty.dnsRules.isEmpty)
        assertNull(RelayVPNDocument.parse("not json"))
    }

    @Test
    fun longestDomainWins() {
        val rules = DNSRules(rules = listOf(DNSRules.Rule(listOf("example.com"), listOf("a")), DNSRules.Rule(listOf("corp.example.com"), listOf("b"))))
        assertEquals(listOf("b"), rules.servers("x.corp.example.com"))
        assertEquals(listOf("a"), rules.servers("www.example.com"))
        assertNull(rules.servers("notexample.com"))
    }

    @Test
    fun readsRegions() {
        val r = RegionsInfo.parse(
            """{"available":true,"default":"home","regions":[{"key":"sg","city":"Singapore","host":"sg.relay.example","state":"off"}]}""",
        )!!
        assertEquals("home", r.locationDefault)
        assertEquals("off", r.region("SG.relay.example")?.state)
        assertNull(RegionsInfo.parse("""{"available":false}"""))
    }
}
