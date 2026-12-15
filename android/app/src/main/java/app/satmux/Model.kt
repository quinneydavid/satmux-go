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

/** A second of traffic as Home and Details show it. */
data class LiveSample(val time: Long, val rttMs: Double?, val downBps: Double, val upBps: Double)

/** Rolling 60-second window for the Home throughput chart. */
object LiveWindow {
    const val DURATION_MS = 60_000L
    const val MAX_SAMPLES = 60

    fun append(
        samples: List<LiveSample>,
        sample: LiveSample,
        windowMs: Long = DURATION_MS,
        limit: Int = MAX_SAMPLES,
    ): List<LiveSample> {
        val kept = (samples + sample).filter { entry ->
            val age = sample.time - entry.time
            age in 0..windowMs
        }
        return if (kept.size > limit) kept.takeLast(limit) else kept
    }

    /** Upper bound for the throughput chart Y axis (in bits per second), always positive. */
    fun yCeilingBps(samples: List<LiveSample>): Double {
        val peak = samples.maxOfOrNull { maxOf(it.downBps, it.upBps) } ?: 0.0
        val safe = if (peak.isFinite() && peak > 0) peak else 0.0
        return maxOf(100_000.0, safe * 1.1)
    }
}

/** Compression saving share from the relay's `/stats.json` window. */
object RelayStatsSummary {
    fun parseCompressionSavedShare(json: String): Double? {
        val window = runCatching { JSONObject(json).optJSONObject("window") }.getOrNull() ?: return null
        val payload = window.optLong("payload_up") + window.optLong("payload_down")
        if (payload <= 0L) return null
        val onWire = window.optLong("dwire_up") + window.optLong("dwire_down")
        val saved = maxOf(0L, payload - onWire)
        return saved.toDouble() / payload.toDouble()
    }
}

object Format {
    /** "35 ms". */
    fun ms(v: Double): String = "${Math.round(v)} ms"

    /** "4.2 Mbps", "850 kbps", "12 Mbps". */
    fun mbps(bitsPerSecond: Double): String {
        val bps = if (bitsPerSecond.isFinite() && bitsPerSecond > 0) bitsPerSecond else 0.0
        return when {
            bps < 1_000_000 -> String.format(Locale.US, "%.0f kbps", bps / 1000)
            bps < 10_000_000 -> String.format(Locale.US, "%.1f Mbps", bps / 1_000_000)
            else -> String.format(Locale.US, "%.0f Mbps", bps / 1_000_000)
        }
    }

    /** Compression saving percentage ("31%"), or null until known. */
    fun savedPercent(share: Double?): String? {
        if (share == null || !share.isFinite()) return null
        val percent = Math.round(share * 100.0).toInt().coerceIn(0, 100)
        return "$percent%"
    }

    /** Session duration for the "Connected For" tile: "1h 12m", "8m", "45s". */
    fun connectedFor(seconds: Double): String {
        val total = if (seconds.isFinite() && seconds > 0) seconds.toLong() else 0L
        return when {
            total < 60 -> "${total}s"
            total < 3_600 -> "${total / 60}m"
            total < 86_400 -> {
                val hours = total / 3_600
                val minutes = (total % 3_600) / 60
                if (minutes > 0) "${hours}h ${minutes}m" else "${hours}h"
            }
            else -> {
                val days = total / 86_400
                val hours = (total % 86_400) / 3_600
                if (hours > 0) "${days}d ${hours}h" else "${days}d"
            }
        }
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
