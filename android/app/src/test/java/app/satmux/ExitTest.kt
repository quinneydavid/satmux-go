package app.satmux

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExitTest {
    @Test
    fun exitChoiceRoundTrips() {
        val all = listOf(ExitChoice.Automatic, ExitChoice.Relay("sg.relay.example"), ExitChoice.Vpn("abc"), ExitChoice.RelayVpn("home~nl"))
        for (c in all) assertEquals(c, ExitChoice.of(c.raw))
        assertNull(ExitChoice.of("relay:"))
        assertNull(ExitChoice.of("home"))
        assertNull(ExitChoice.of(null))
    }

    @Test
    fun automaticPicksTheFastest() {
        val best = ExitChooser.best(
            listOf(
                ExitCandidate("sg", own = false, ms = 80.0),
                ExitCandidate("jp", own = false, ms = 35.0),
                ExitCandidate("home", own = true, ms = 120.0),
                ExitCandidate("au", own = false, ms = null),
            ),
        )
        assertEquals("jp", best?.host)
    }

    @Test
    fun ownServerWinsWithinTwentyMs() {
        val c = listOf(ExitCandidate("jp", false, 35.0), ExitCandidate("home", true, 55.0), ExitCandidate("parents", true, 50.0))
        assertEquals(listOf("parents", "jp", "home"), ExitChooser.rank(c).map { it.host })
        val far = listOf(ExitCandidate("jp", false, 35.0), ExitCandidate("home", true, 55.1))
        assertEquals("jp", ExitChooser.best(far)?.host)
        // a stopped region costs about a minute
        val stopped = listOf(ExitCandidate("sg", false, 20.0, stopped = true), ExitCandidate("jp", false, 90.0))
        assertEquals("jp", ExitChooser.best(stopped)?.host)
        assertEquals(listOf("jp", "sg", "x"), ExitChooser.rank(stopped + ExitCandidate("x", false, null)).map { it.host })
        assertNull(ExitChooser.best(listOf(ExitCandidate("x", false, null))))
    }

    @Test
    fun quality() {
        assertEquals(Quality.GOOD, Quality.grade(6, 6, 10.0))
        assertEquals(Quality.FAIR, Quality.grade(5, 6, 10.0))
        assertEquals(Quality.FAIR, Quality.grade(6, 6, 50.0))
        assertEquals(Quality.POOR, Quality.grade(2, 6, 10.0))
        assertEquals(Quality.POOR, Quality.grade(6, 6, 130.0))
        assertEquals(Quality.POOR, Quality.grade(0, 6, null))
        assertEquals(20.0, Quality.jitter(listOf(100.0, 120.0, 100.0))!!, 0.001)
        assertNull(Quality.jitter(listOf(100.0, 120.0)))
    }

    @Test
    fun networkCheck() {
        assertEquals(NetworkCheck.ONLINE, NetworkCheck.of(204, 0))
        assertEquals(NetworkCheck.PORTAL, NetworkCheck.of(200, 512))
        assertEquals(NetworkCheck.PORTAL, NetworkCheck.of(302, 0))
        assertEquals(NetworkCheck.OFFLINE, NetworkCheck.of(null, 0))
        assertTrue(NetworkCheck.cantConnect(false, NetworkCheck.ONLINE))
        assertFalse(NetworkCheck.cantConnect(true, NetworkCheck.ONLINE))
        assertFalse(NetworkCheck.cantConnect(false, NetworkCheck.PORTAL))
    }

    @Test
    fun regionNames() {
        assertEquals("Singapore", RegionNames.city("sg.relay.example"))
        assertEquals("other.example", RegionNames.city("other.example"))
    }
}
