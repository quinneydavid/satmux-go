package app.satmux

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** srv= and vpn= in the link, and what the app builds from them. Same cases as SatmuxKit's. */
class ProfileTest {
    private val pin = "5a".repeat(32)
    private val pin2 = "6b".repeat(32)
    private val psk = "000102030405060708090a0b0c0d0e0f"

    @Test
    fun readsServers() {
        val s = OwnServer.parse("parents.example:8444~$pin~Parents%E2%80%99%20House")!!
        assertEquals(OwnServer("parents.example", 8444, pin, "Parents’ House"), s)
        assertEquals("2001:db8::1", OwnServer.parse("[2001:db8::1]:443~$pin")!!.name)
        assertEquals("cabin.example", OwnServer.parse("cabin.example:443~$pin")!!.label)
        assertNull(OwnServer.parse("cabin.example~$pin"))
        assertNull(OwnServer.parse("cabin.example:0~$pin"))
        assertNull(OwnServer.parse("cabin.example:443~abcd"))
        assertNull(OwnServer.parse(":443~$pin"))
    }

    @Test
    fun readsRelayVPNs() {
        val v = RelayVPN.parse("home.example~office~Office~0~198.51.100.0/24,203.0.113.0/24")!!
        assertEquals(RelayVPN("home.example", "office", "Office", false, listOf("198.51.100.0/24", "203.0.113.0/24")), v)
        assertEquals("home.example~office", v.key)
        assertEquals("Reaches 198.51.100.0/24, 203.0.113.0/24", v.reachSummary)
        // a label with "~" in it: server and id from the left, exit and CIDRs from the right
        val t = RelayVPN.parse("home.example~nl~Home%20~%20NL~1~0.0.0.0/0")!!
        assertEquals("Home ~ NL", t.label)
        assertTrue(t.exit)
        assertEquals("Reaches everything", t.reachSummary)
        val tilde = RelayVPN.parse("home.example~x~A~B~0~203.0.113.0/25")!!
        assertEquals("A~B", tilde.label)
        // all addresses means it can be the exit, whatever the flag
        assertTrue(RelayVPN.parse("home.example~lab~Lab~0~0.0.0.0/0")!!.exit)
        assertEquals("lab", RelayVPN.parse("home.example~lab~~0~203.0.113.0/24")!!.label)
        assertNull(RelayVPN.parse("home.example~lab~Lab~2~203.0.113.0/24"))
        assertNull(RelayVPN.parse("home.example~lab~0~203.0.113.0/24"))
        assertNull(RelayVPN.parse("~lab~Lab~0~203.0.113.0/24"))
    }

    @Test
    fun readsLink() {
        val link = "satmux://$psk@Home.Example:8444?pin=$pin&name=Phone&proto=5&alt=993,443&kd=1" +
            "&relay=sg.relay.example:443~$pin2&srv=parents.example:8444~$pin2~Parents&srv=bad" +
            "&vpn=home.example~office~Office~0~198.51.100.0/24&vpn=broken"
        val info = LinkInfo.parse(link)!!
        assertEquals("home.example", info.host)
        assertEquals(5, info.proto)
        assertTrue(info.keyDerivation)
        assertEquals(listOf(993, 443), info.altPorts)
        assertEquals(listOf("parents.example"), info.servers.map { it.name })
        assertEquals(listOf("office"), info.relayVPNs.map { it.id })
        val relay = JSONObject(info.relayJson(info.servers[0]))
        assertEquals("parents.example", relay.getString("host"))
        assertEquals("[8444,993,443]", relay.getJSONArray("ports").toString())
        assertEquals(LinkInfo.relayKey(psk, "parents.example"), relay.getString("psk"))
        assertEquals(pin2, relay.getString("pin"))
        assertEquals(5, relay.getInt("proto"))
        assertNull(LinkInfo.parse("https://example.com"))
        assertNull(LinkInfo.parse("satmux://00@relay.example?pin=$pin"))
    }

    @Test
    fun relayKeyMatchesTheRelay() {
        // satmux.py relay_key(bytes.fromhex(psk), "far.example")
        val expected = "666be7cd2b5a6aa33f29dd127a07fddb007a641cfdae13d281f16b7f2c1f65ac"
        assertEquals(expected, LinkInfo.relayKey(psk, "far.example"))
        assertEquals(expected, LinkInfo.relayKey(psk, " FAR.example. "))
    }

    @Test
    fun profileJoinsCoreAndLink() {
        val core = ProfileInfo(
            "Phone", "home.example",
            listOf("""{"host":"home.example","ports":[8444]}""", """{"host":"sg.relay.example","ports":[443]}"""),
        )
        val link = LinkInfo.parse(
            "satmux://$psk@home.example?pin=$pin&srv=parents.example:8444~$pin2~Parents&srv=sg.relay.example:443~$pin2" +
                "&vpn=parents.example~lab~Lab~0~203.0.113.0/25",
        )
        val p = Profile.of(core, link)
        assertEquals(listOf("sg.relay.example"), p.regions.map { it.first })
        assertEquals(listOf("parents.example"), p.servers.map { it.name }) // a region is not also a server
        assertEquals(listOf("home.example", "sg.relay.example", "parents.example"), p.allRelays.map { it.first })
        assertEquals("parents.example", JSONObject(p.relay("PARENTS.example")!!).getString("host"))
        assertEquals("Home", p.serverLabel("home.example"))
        assertEquals("Parents", p.serverLabel("parents.example"))
        assertFalse(p.relayVPNs.isEmpty())
    }

    /** plan=1 (only from a hosted service) puts "Included with your plan." under the regions. */
    @Test
    fun planShowsRegionsFooter() {
        val core = ProfileInfo(
            "Phone", "home.example",
            listOf("""{"host":"home.example","ports":[8444]}""", """{"host":"sg.relay.example","ports":[443]}"""),
        )
        val base = "satmux://$psk@home.example?pin=$pin&relay=sg.relay.example:443~$pin2"
        assertFalse(LinkInfo.parse(base)!!.plan)
        assertNull(Profile.of(core, LinkInfo.parse(base)).regionsFooter)
        assertNull(Profile.of(core, LinkInfo.parse("$base&plan=0")).regionsFooter)
        assertNull(Profile.of(core, null).regionsFooter)
        assertTrue(LinkInfo.parse("$base&plan=1")!!.plan)
        assertEquals("Included with your plan.", Profile.of(core, LinkInfo.parse("$base&plan=1")).regionsFooter)
    }
}
