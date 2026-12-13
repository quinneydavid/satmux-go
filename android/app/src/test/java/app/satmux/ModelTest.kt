package app.satmux

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ModelTest {
    private val pin = "5a".repeat(32)

    @Test
    fun findsLinkInText() {
        val link = "satmux://${"00".repeat(16)}@relay.example:8444?pin=$pin&name=Home"
        assertEquals(link, findLink(link))
        assertEquals(link, findLink("Your profile: $link."))
        assertEquals(link, findLink("  $link\n"))
        assertNull(findLink("https://example.com"))
    }

    @Test
    fun readsProfileJson() {
        val json = """{"name":"Home","host":"relay.example","relays":[{"host":"relay.example","ports":[8444]},
            {"host":"far.example","ports":[443]}]}"""
        val p = ProfileInfo.parse(json)
        assertEquals("Home", p.name)
        assertEquals(2, p.relays.size)
        assertEquals("far.example", JSONObject(p.relays[1]).getString("host"))
    }

    @Test
    fun readsTunnelConfig() {
        val cfg = TunnelConfig.parse(JSONObject("""{"ipv4":"192.0.2.5","prefix":16,"dns":["192.0.2.1"],"mtu":1400}"""))!!
        assertEquals(TunnelConfig("192.0.2.5", 16, listOf("192.0.2.1"), 1400), cfg)
        val bare = TunnelConfig.parse(JSONObject("""{"ipv4":"192.0.2.6"}"""))!!
        assertEquals(TunnelConfig("192.0.2.6", 24, listOf("1.1.1.1"), 1380), bare)
        assertNull(TunnelConfig.parse(JSONObject("""{"error":"no"}""")))
    }

    @Test
    fun readsStats() {
        val s = Stats.parse(
            """{"carriersReady":3,"carriersWanted":6,"bytesUp":1500,"bytesDown":2500000,"rttMs":null,
            "relay":"sg.relay.example","address":"192.0.2.5","statsURL":"http://192.0.2.1:8445/","reconnects":2,"lastError":null}""",
        )
        assertEquals("sg.relay.example", s.relay)
        assertEquals("http://192.0.2.1:8445/", s.statsURL)
        assertEquals(2L, s.reconnects)
        assertNull(s.lastError)
        assertEquals(3, s.carriersReady)
        assertEquals(6, s.carriersWanted)
        assertNull(s.rttMs)
        assertEquals("1.5 KB", Format.bytes(s.bytesUp))
        assertEquals("2.5 MB", Format.bytes(s.bytesDown))
        assertEquals("12 bytes", Format.bytes(12))
        assertEquals("120 MB", Format.bytes(120_000_000))
        assertEquals("35 ms", Format.ms(34.6))
        assertEquals("850 kbps", Format.mbps(850_000.0))
        assertEquals("4.2 Mbps", Format.mbps(4_200_000.0))
        assertEquals("12 Mbps", Format.mbps(12_000_000.0))
    }
}
