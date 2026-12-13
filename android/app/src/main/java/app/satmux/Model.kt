package app.satmux

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/** A satmux:// link inside pasted text or a QR code, or null. */
fun findLink(text: String): String? =
    Regex("""satmux://\S+""", RegexOption.IGNORE_CASE).find(text)?.value?.trimEnd('.', ',', ')', '"', '\'')

/** A profile as the core reads it: the profile's own relay first. */
data class ProfileInfo(val name: String, val host: String, val relays: List<String>) {
    companion object {
        fun parse(json: String): ProfileInfo {
            val o = JSONObject(json)
            val list = o.getJSONArray("relays")
            return ProfileInfo(o.getString("name"), o.getString("host"), List(list.length()) { list.getJSONObject(it).toString() })
        }
    }
}

/** The tunnel settings from the relay (the core's config event). */
data class TunnelConfig(val ipv4: String, val prefix: Int, val dns: List<String>, val mtu: Int) {
    companion object {
        fun parse(o: JSONObject): TunnelConfig? {
            val ip = o.optString("ipv4").takeIf { it.isNotEmpty() } ?: return null
            val dns = o.optJSONArray("dns") ?: JSONArray()
            return TunnelConfig(
                ipv4 = ip,
                prefix = o.optInt("prefix", 24),
                dns = List(dns.length()) { dns.getString(it) }.filter { it.isNotEmpty() }.ifEmpty { listOf("1.1.1.1") },
                mtu = o.optInt("mtu", 1380),
            )
        }
    }
}

/** What the main screen shows of the core's statistics. */
data class Stats(
    val carriersReady: Int = 0,
    val carriersWanted: Int = 0,
    val bytesUp: Long = 0,
    val bytesDown: Long = 0,
    val rttMs: Double? = null,
    val connectedSince: Double? = null,
    /** The relay the tunnel runs through. */
    val relay: String? = null,
    val address: String? = null,
    /** The relay's tunnel gateway ("http://192.0.2.1:8445/"). */
    val statsURL: String? = null,
    val reconnects: Long = 0,
    val lastError: String? = null,
) {
    companion object {
        fun parse(json: String): Stats {
            val o = JSONObject(json)
            fun num(key: String): Double? = if (o.isNull(key)) null else o.optDouble(key).takeIf { !it.isNaN() }
            return Stats(
                carriersReady = o.optInt("carriersReady"),
                carriersWanted = o.optInt("carriersWanted"),
                bytesUp = o.optLong("bytesUp"),
                bytesDown = o.optLong("bytesDown"),
                rttMs = num("rttMs"),
                connectedSince = num("connectedSince"),
                relay = o.optString("relay").takeIf { it.isNotEmpty() && !o.isNull("relay") },
                address = o.optString("address").takeIf { it.isNotEmpty() && !o.isNull("address") },
                statsURL = o.optString("statsURL").takeIf { it.isNotEmpty() && !o.isNull("statsURL") },
                reconnects = o.optLong("reconnects"),
                lastError = o.optString("lastError").takeIf { it.isNotEmpty() && !o.isNull("lastError") },
            )
        }
    }
}

object Format {
    /** "35 ms". */
    fun ms(v: Double): String = "${Math.round(v)} ms"

    /** "4.2 Mbps", "850 kbps", "12 Mbps". */
    fun mbps(bitsPerSecond: Double): String = when {
        bitsPerSecond < 1_000_000 -> String.format(Locale.US, "%.0f kbps", bitsPerSecond / 1000)
        bitsPerSecond < 10_000_000 -> String.format(Locale.US, "%.1f Mbps", bitsPerSecond / 1_000_000)
        else -> String.format(Locale.US, "%.0f Mbps", bitsPerSecond / 1_000_000)
    }

    fun bytes(n: Long): String {
        if (n < 1000) return "$n bytes"
        val units = listOf("KB", "MB", "GB", "TB")
        var v = n / 1000.0
        var i = 0
        while (v >= 1000 && i < units.size - 1) {
            v /= 1000
            i++
        }
        return if (v < 10) String.format(Locale.US, "%.1f %s", v, units[i]) else String.format(Locale.US, "%.0f %s", v, units[i])
    }
}
