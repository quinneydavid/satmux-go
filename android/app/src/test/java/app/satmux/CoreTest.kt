package app.satmux

import app.satmux.core.SatmuxCore
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * The JNI layer, with the core built for this machine (`make android-test` builds it into
 * rust/target/release). Skipped when it is not there, unless SATMUX_REQUIRE_CORE is set. With
 * SATMUX_TEST_PROFILE and SATMUX_TEST_RELAY (tests/probe_harness.py), it also connects to a relay.
 */
class CoreTest {
    private val pin = "5a".repeat(32)
    private val psk = "00".repeat(16)

    @Before
    fun core() {
        val loaded = runCatching { SatmuxCore.version() }.isSuccess
        if (System.getenv("SATMUX_REQUIRE_CORE") != null) assertTrue("core library not found", loaded)
        assumeTrue(loaded)
    }

    @Test
    fun version() {
        assertTrue(SatmuxCore.version().matches(Regex("""\d+\.\d+\.\d+""")))
    }

    @Test
    fun readsProfile() {
        val p = ProfileInfo.parse(
            SatmuxCore.profile("satmux://$psk@Home.Example:993?pin=$pin&name=Home&proto=5&relay=far.example:443~$pin"),
        )
        assertEquals("Home", p.name)
        assertEquals("home.example", p.host)
        val first = JSONObject(p.relays[0])
        assertEquals("home.example", first.getString("host"))
        assertEquals(993, first.getJSONArray("ports").getInt(0))
        assertEquals(psk, first.getString("psk"))
        assertEquals(5, first.getInt("proto"))
        assertEquals("far.example", JSONObject(p.relays[1]).getString("host"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsOtherLinks() {
        SatmuxCore.profile("https://example.com")
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsBadRelay() {
        SatmuxCore.create("""{"host":"127.0.0.1","ports":[1],"psk":"$psk","pin":"00"}""", "") { }
    }

    @Test
    fun ranksUnreachableLast() {
        val relays = JSONArray(listOf(JSONObject().put("host", "127.0.0.1").put("ports", JSONArray(listOf(1)))))
        val ranked = JSONArray(SatmuxCore.rank(relays.toString(), 500))
        assertEquals(1, ranked.length())
        assertTrue(ranked.getJSONObject(0).isNull("ms"))
    }

    @Test
    fun createsAndFrees() {
        val h = SatmuxCore.create("""{"host":"127.0.0.1","ports":[1],"psk":"$psk","pin":"$pin"}""", "") { }
        assertNotEquals(0L, h)
        assertEquals(0, JSONObject(SatmuxCore.stats(h)).getInt("carriersReady"))
        // no tunnel yet: the gateway answers at once with an error, not a status
        val answer = JSONObject(SatmuxCore.gateway(h, "GET", "vpn.json", "", 2000))
        assertTrue(answer.toString(), answer.has("error") && !answer.has("status"))
        SatmuxCore.free(h)
    }

    @Test
    fun connectsToRelay() {
        val link = System.getenv("SATMUX_TEST_PROFILE")
        val relayAt = System.getenv("SATMUX_TEST_RELAY")
        assumeTrue(link != null && relayAt != null)
        val relay = JSONObject(ProfileInfo.parse(SatmuxCore.profile(link!!)).relays[0])
        relay.put("host", relayAt!!.substringBeforeLast(':'))
        relay.put("ports", JSONArray(listOf(relayAt.substringAfterLast(':').toInt())))
        val events = LinkedBlockingQueue<JSONObject>()
        val options = JSONObject().put("carriers", 3).put("client", "satmux-android-test").toString()
        val h = SatmuxCore.create(relay.toString(), options) { events.add(JSONObject(it)) }
        try {
            SatmuxCore.start(h)
            var config: TunnelConfig? = null
            while (config == null) {
                val e = events.poll(25, TimeUnit.SECONDS) ?: throw AssertionError("no event from the core")
                when (e.getString("type")) {
                    "config" -> config = TunnelConfig.parse(e.getJSONObject("config"))
                    "error" -> throw AssertionError("core: ${e.getString("error")}")
                }
            }
            println("tunnel up through JNI: address ${config.ipv4}, mtu ${config.mtu}")
            var stats = Stats()
            for (i in 0 until 50) {
                stats = Stats.parse(SatmuxCore.stats(h))
                if (stats.carriersReady >= 1) break
                Thread.sleep(100)
            }
            assertTrue("no carrier ready", stats.carriersReady >= 1)
            println("connections ${stats.carriersReady} of ${stats.carriersWanted}")
        } finally {
            SatmuxCore.free(h)
        }
        events.clear()
        Thread.sleep(300)
        assertTrue("event after free", events.isEmpty())
    }
}
