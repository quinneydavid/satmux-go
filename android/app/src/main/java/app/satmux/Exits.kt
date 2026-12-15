package app.satmux

/** Where traffic leaves: chosen on the Exit screen. Stored as its [raw] text. */
sealed class ExitChoice {
    /** The fastest relay (a Satmux region or one of the user's servers). */
    data object Automatic : ExitChoice()

    /** One relay, by host: a Satmux region, the home relay or another of the user's servers. */
    data class Relay(val host: String) : ExitChoice()

    /** A VPN on this device that carries everything (by its id). */
    data class Vpn(val id: String) : ExitChoice()

    /** A VPN one of the user's servers runs ([RelayVPN.key]). */
    data class RelayVpn(val key: String) : ExitChoice()

    val raw: String
        get() = when (this) {
            Automatic -> "auto"
            is Relay -> "relay:$host"
            is Vpn -> "vpn:$id"
            is RelayVpn -> "rvpn:$key"
        }

    companion object {
        fun of(raw: String?): ExitChoice? = when {
            raw == null -> null
            raw == "auto" -> Automatic
            raw.startsWith("relay:") && raw.length > 6 -> Relay(raw.substring(6))
            raw.startsWith("vpn:") && raw.length > 4 -> Vpn(raw.substring(4))
            raw.startsWith("rvpn:") && raw.length > 5 -> RelayVpn(raw.substring(5))
            else -> null
        }
    }
}

/** One relay the Automatic exit can pick. */
data class ExitCandidate(val host: String, val own: Boolean, val ms: Double?, val stopped: Boolean = false) {
    /** Its latency, plus about a minute when it must be started first. */
    val cost: Double?
        get() = when {
            ms == null -> if (stopped) ExitChooser.START_COST else null
            else -> ms + if (stopped) ExitChooser.START_COST else 0.0
        }
}

/**
 * The Automatic exit: the fastest relay, except that one of the user's own servers wins when it is
 * within [OWN_MARGIN] ms of the fastest Satmux region.
 */
object ExitChooser {
    const val OWN_MARGIN = 20.0
    const val START_COST = 60_000.0

    /** Best first; those with no known cost last, in their order. */
    fun rank(candidates: List<ExitCandidate>): List<ExitCandidate> {
        val known = candidates.withIndex().filter { it.value.cost != null }
            .sortedWith(compareBy<IndexedValue<ExitCandidate>> { it.value.cost }.thenBy { it.index })
            .map { it.value }
            .toMutableList()
        val fastest = known.firstOrNull()
        val own = known.firstOrNull { it.own }
        if (fastest != null && !fastest.own && own != null && own.cost!! - fastest.cost!! <= OWN_MARGIN) {
            known.remove(own)
            known.add(0, own)
        }
        return known + candidates.filter { it.cost == null }
    }

    fun best(candidates: List<ExitCandidate>): ExitCandidate? = rank(candidates).firstOrNull { it.cost != null }
}

/** The Quality tile. */
enum class Quality(val title: String) {
    GOOD("Good"), FAIR("Fair"), POOR("Poor");

    companion object {
        fun grade(ready: Int, wanted: Int, jitterMs: Double?): Quality {
            if (ready <= 0) return POOR
            val jitter = jitterMs ?: 0.0
            if (jitter > 120 || (wanted > 1 && ready * 2 < wanted)) return POOR
            if (jitter > 40 || ready < wanted) return FAIR
            return GOOD
        }

        /** The mean change between consecutive latency readings (null for fewer than three). */
        fun jitter(rtts: List<Double>): Double? {
            if (rtts.size <= 2) return null
            return rtts.zipWithNext { a, b -> kotlin.math.abs(b - a) }.average()
        }
    }
}

/** What a check of the network says when no relay answered. */
enum class NetworkCheck {
    /** The internet answers (the check URL gives 204). */
    ONLINE,

    /** A login page is in the way. */
    PORTAL,

    /** Nothing answers. */
    OFFLINE;

    companion object {
        /** Satmux can't connect here: the internet works and no relay answered. */
        fun cantConnect(relayAnswered: Boolean, check: NetworkCheck) = !relayAnswered && check == ONLINE

        /** From the answer to http://connectivitycheck.gstatic.com/generate_204 (null: no answer). */
        fun of(status: Int?, bodyLength: Int): NetworkCheck = when {
            status == null -> OFFLINE
            status == 204 || (status == 200 && bodyLength == 0) -> ONLINE
            else -> PORTAL
        }
    }
}

/** Region names by the first label of a Satmux region's host ("sg.relay.example" -> Singapore). */
object RegionNames {
    private val cities = mapOf(
        "nl" to "Amsterdam", "de" to "Frankfurt", "gb" to "London", "fr" to "Paris", "us" to "New York",
        "usw" to "Los Angeles", "sg" to "Singapore", "jp" to "Tokyo", "au" to "Sydney",
        "dfw" to "Dallas", "hnl" to "Honolulu", "icn" to "Seoul",
    )

    fun city(host: String): String = cities[host.substringBefore('.').lowercase()] ?: host

    val all: Collection<String> get() = cities.values
}
