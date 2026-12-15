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

    @Test
    fun formatsConnectedFor() {
        assertEquals("0s", Format.connectedFor(-5.0))
        assertEquals("0s", Format.connectedFor(0.0))
        assertEquals("45s", Format.connectedFor(45.9))
        assertEquals("1m", Format.connectedFor(60.0))
        assertEquals("8m", Format.connectedFor(8 * 60.0 + 25.0))
        assertEquals("1h", Format.connectedFor(3_600.0))
        assertEquals("1h 12m", Format.connectedFor(3_600.0 + 12 * 60.0 + 9.0))
        assertEquals("1d", Format.connectedFor(86_400.0))
        assertEquals("1d 3h", Format.connectedFor(86_400.0 + 3 * 3_600.0 + 20 * 60.0))
    }

    @Test
    fun formatsSavedPercent() {
        assertNull(Format.savedPercent(null))
        assertNull(Format.savedPercent(Double.NaN))
        assertEquals("0%", Format.savedPercent(0.0))
        assertEquals("0%", Format.savedPercent(-0.2))
        assertEquals("31%", Format.savedPercent(0.312))
        assertEquals("32%", Format.savedPercent(0.316))
        assertEquals("100%", Format.savedPercent(1.5))
    }

    @Test
    fun parsesRelayCompressionSavedShare() {
        val json = """{"window":{"payload_up":70000,"payload_down":330000,"dwire_up":50000,"dwire_down":226000}}"""
        val share = RelayStatsSummary.parseCompressionSavedShare(json)!!
        assertEquals(0.31, share, 0.0001)
        assertEquals("31%", Format.savedPercent(share))
        assertNull(RelayStatsSummary.parseCompressionSavedShare("""{"window":{"payload_up":0,"payload_down":0}}"""))
        assertNull(RelayStatsSummary.parseCompressionSavedShare("""{}"""))
        assertNull(RelayStatsSummary.parseCompressionSavedShare("not json"))
        assertEquals(
            0.0,
            RelayStatsSummary.parseCompressionSavedShare("""{"window":{"payload_up":100,"dwire_up":150}}""")!!,
            0.0001,
        )
    }

    @Test
    fun rollingLiveWindowKeepsLast60SecondsAndSamples() {
        val base = 1_700_000_000_000L
        var samples = emptyList<LiveSample>()
        for (i in 0 until 75) {
            samples = LiveWindow.append(samples, LiveSample(base + i * 1_000L, 120.0, i * 100_000.0, 50_000.0))
        }
        assertEquals(60, samples.size)
        assertEquals(base + 15_000L, samples.first().time)
        assertEquals(base + 74_000L, samples.last().time)

        val pruned = LiveWindow.append(
            listOf(
                LiveSample(base, 100.0, 1e6, 1e5),
                LiveSample(base + 30_000L, 100.0, 2e6, 1e5),
            ),
            LiveSample(base + 70_000L, 100.0, 3e6, 1e5),
        )
        assertEquals(2, pruned.size)
        assertEquals(base + 30_000L, pruned[0].time)
        assertEquals(base + 70_000L, pruned[1].time)

        assertEquals(100_000.0, LiveWindow.yCeilingBps(emptyList()), 0.001)
        assertEquals(11_000_000.0, LiveWindow.yCeilingBps(listOf(LiveSample(base, null, 10_000_000.0, 1_000_000.0))), 0.001)
    }
}
