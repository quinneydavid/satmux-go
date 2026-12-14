package app.satmux

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.KeyGenerator

/** The same code as with the Android Keystore key, with a key made here. */
class SealerTest {
    private fun key() = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private val config = "[Interface]\nPrivateKey = test-private-key\n[Peer]\nPublicKey = test-public-key\n"

    @Test
    fun sealsAndOpens() {
        val k = key()
        val sealer = Sealer { k }
        val a = sealer.seal(config)
        val b = sealer.seal(config)
        assertTrue(Sealer.isSealed(a))
        assertFalse(a.contains("PrivateKey"))
        assertNotEquals("a fresh IV each time", a, b)
        assertEquals(config, sealer.open(a))
        assertEquals(config, sealer.open(b))
    }

    @Test
    fun plainTextFromEarlierVersionsAndWrongKeys() {
        val sealer = Sealer { key() } // a new key for each call
        assertEquals(config, sealer.open(config))
        assertNull(sealer.open(sealer.seal(config)))
        val k = key()
        val good = Sealer { k }.seal(config)
        val damaged = good.dropLast(4) + "AAAA"
        assertNull(Sealer { k }.open(damaged))
    }
}
