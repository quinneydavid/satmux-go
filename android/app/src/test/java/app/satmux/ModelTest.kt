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
        assertEquals(1, Location.HOME.relays(p).size)
        assertEquals(2, Location.AUTOMATIC.relays(p).size)
    }

    @Test
    fun locationIsAutomaticOrHome() {
        assertEquals(listOf("Automatic", "Home"), Location.entries.map { it.title })
        assertEquals(Location.AUTOMATIC, Location.of(null))
        assertEquals(Location.AUTOMATIC, Location.of("frankfurt"))
        assertEquals(Location.HOME, Location.of("home"))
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
        val s = Stats.parse("""{"carriersReady":3,"carriersWanted":6,"bytesUp":1500,"bytesDown":2500000,"rttMs":null}""")
        assertEquals(3, s.carriersReady)
        assertEquals(6, s.carriersWanted)
        assertNull(s.rttMs)
        assertEquals("1.5 KB", Format.bytes(s.bytesUp))
        assertEquals("2.5 MB", Format.bytes(s.bytesDown))
        assertEquals("12 bytes", Format.bytes(12))
        assertEquals("120 MB", Format.bytes(120_000_000))
    }
}
