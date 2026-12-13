package app.satmux

import org.json.JSONArray
import org.json.JSONObject

/** An IPv4 range ("198.51.100.0/24"), the host bits cleared. */
data class IPv4Prefix(val network: Long, val length: Int) {
    val isDefault: Boolean get() = length == 0

    val address: String get() = format(network)

    override fun toString() = "$address/$length"

    fun contains(ip: Long): Boolean = length == 0 || (ip xor network) shr (32 - length) == 0L

    fun contains(other: IPv4Prefix): Boolean = other.length >= length && contains(other.network)

    private val mask: Long get() = if (length == 0) 0L else (0xffffffffL shl (32 - length)) and 0xffffffffL

    /** The two halves (one bit longer). */
    fun halves(): List<IPv4Prefix> {
        val bit = 1L shl (31 - length)
        return listOf(IPv4Prefix(network, length + 1), IPv4Prefix(network or bit, length + 1))
    }

    companion object {
        fun parse(text: String): IPv4Prefix? {
            val parts = text.trim().split("/")
            if (parts.size != 2) return null
            val ip = parseAddress(parts[0]) ?: return null
            val length = parts[1].toIntOrNull()?.takeIf { it in 0..32 } ?: return null
            val p = IPv4Prefix(0, length)
            return IPv4Prefix(ip and p.mask, length)
        }

        fun parseAddress(text: String): Long? {
            val parts = text.trim().split(".")
            if (parts.size != 4) return null
            var v = 0L
            for (part in parts) {
                if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) return null
                val n = part.toInt()
                if (n > 255) return null
                v = (v shl 8) or n.toLong()
            }
            return v
        }

        fun format(ip: Long) = "${(ip shr 24) and 255}.${(ip shr 16) and 255}.${(ip shr 8) and 255}.${ip and 255}"

        /** All IPv4 traffic: 0.0.0.0/0, or its two halves. */
        fun coversEverything(cidrs: List<String>): Boolean {
            val prefixes = cidrs.mapNotNull { parse(it) }
            if (prefixes.any { it.isDefault }) return true
            return prefixes.filter { it.length == 1 }.map { it.network }.toSet().size == 2
        }

        val privateRanges = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    }
}

/**
 * What the app needs from a WireGuard or AmneziaWG client config (wg-quick format): addresses,
 * DNS, the peer's endpoint and AllowedIPs. The private key stays in the text.
 */
data class WireGuardConfig(
    val addresses: List<String>,
    val dns: List<String>,
    val allowedIPs: List<String>,
    val endpoint: String?,
    val isAmnezia: Boolean,
) {
    val typeName: String get() = if (isAmnezia) "AmneziaWG" else "WireGuard"

    /** The endpoint's host. */
    val server: String?
        get() {
            val e = endpoint?.takeIf { it.isNotEmpty() } ?: return null
            if (e.startsWith("[") && e.contains(']')) return e.substring(1, e.indexOf(']'))
            val colon = e.lastIndexOf(':')
            return if (colon < 0) e else e.substring(0, colon)
        }

    val ipv4AllowedIPs: List<String> get() = allowedIPs.filter { IPv4Prefix.parse(it) != null }

    val carriesEverything: Boolean get() = IPv4Prefix.coversEverything(allowedIPs)

    /** For a full-tunnel config used for its network only: the /24 of each IPv4 address and DNS server. */
    val suggestedReaches: List<String>
        get() {
            val out = mutableListOf<String>()
            for (text in addresses + dns) {
                val host = text.substringBefore('/')
                val ip = IPv4Prefix.parseAddress(host) ?: continue
                val value = IPv4Prefix.parse("${IPv4Prefix.format(ip)}/24").toString()
                if (value !in out) out += value
            }
            return out
        }

    companion object {
        private val amneziaKeys = setOf(
            "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
        )

        /** Null when the text is not a client config (no private key, no peer with a public key). */
        fun parse(text: String): WireGuardConfig? {
            var section = ""
            var hasKey = false
            var hasPeer = false
            val addresses = mutableListOf<String>()
            val dns = mutableListOf<String>()
            val allowed = mutableListOf<String>()
            var endpoint: String? = null
            var amnezia = false
            for (raw in text.lines()) {
                val line = raw.substringBefore('#').substringBefore(';').trim()
                if (line.startsWith("[")) {
                    section = line.trim('[', ']', ' ').lowercase()
                    continue
                }
                val eq = line.indexOf('=')
                if (eq < 0) continue
                val key = line.substring(0, eq).trim().lowercase()
                val value = line.substring(eq + 1).trim()
                when {
                    section == "interface" && key == "privatekey" -> hasKey = value.isNotEmpty()
                    section == "interface" && key == "address" -> addresses += list(value)
                    section == "interface" && key == "dns" -> dns += list(value)
                    section == "interface" && key in amneziaKeys -> amnezia = true
                    section == "peer" && key == "publickey" -> hasPeer = hasPeer || value.isNotEmpty()
                    section == "peer" && key == "endpoint" -> endpoint = endpoint ?: value
                    section == "peer" && key == "allowedips" -> allowed += list(value)
                }
            }
            if (!hasKey || !hasPeer) return null
            return WireGuardConfig(addresses, dns, allowed, endpoint, amnezia)
        }

        fun looksLikeConfig(text: String) =
            text.contains("[Interface]") && text.contains("[Peer]") && text.contains("PrivateKey", ignoreCase = true)

        private fun list(value: String) = value.split(",").map { it.trim() }.filter { it.isNotEmpty() }

        /** "home-wg" -> "Home Wg", "vpn.example.com" -> "Vpn". */
        fun niceName(raw: String): String {
            val first = raw.substringBefore('.')
            val name = first.split('-', '_', ' ').filter { it.isNotEmpty() }
                .joinToString(" ") { it.replaceFirstChar { c -> c.uppercase() } }
            return name.ifEmpty { "VPN" }
        }
    }
}

/** A VPN on this device. Its config (private key inside) is kept apart, by id. */
data class VPNProfile(
    val id: String,
    val name: String,
    val type: String,
    val server: String,
    val reaches: List<String>,
    val dns: List<String>,
    val on: Boolean,
    val fullTunnel: Boolean,
) {
    val reachesEverything: Boolean get() = IPv4Prefix.coversEverything(reaches)

    val reachSummary: String
        get() = when {
            reachesEverything -> "Reaches everything"
            reaches.isEmpty() -> "Reaches nothing"
            reaches.size == 1 -> "Reaches ${reaches[0]}"
            else -> "Reaches ${reaches[0]} and ${reaches.size - 1} more"
        }

    /** What it carries when on and not the exit (nothing when it reaches everything). */
    val routedPrefixes: List<IPv4Prefix> get() = if (reachesEverything) emptyList() else reaches.mapNotNull { IPv4Prefix.parse(it) }

    fun toJson(): JSONObject = JSONObject()
        .put("id", id).put("name", name).put("type", type).put("server", server)
        .put("reaches", JSONArray(reaches)).put("dns", JSONArray(dns)).put("on", on).put("fullTunnel", fullTunnel)

    companion object {
        fun from(id: String, name: String, config: WireGuardConfig) = VPNProfile(
            id = id,
            name = name,
            type = config.typeName,
            server = config.server.orEmpty(),
            reaches = config.ipv4AllowedIPs,
            dns = config.dns,
            on = true,
            fullTunnel = config.carriesEverything,
        )

        fun fromJson(o: JSONObject): VPNProfile {
            fun list(key: String) = o.optJSONArray(key)?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty()
            return VPNProfile(
                id = o.getString("id"),
                name = o.optString("name"),
                type = o.optString("type", "WireGuard"),
                server = o.optString("server"),
                reaches = list("reaches"),
                dns = list("dns"),
                on = o.optBoolean("on"),
                fullTunnel = o.optBoolean("fullTunnel"),
            )
        }
    }
}

/** "Home and Work both use 198.51.100.0/24." */
data class VPNConflict(val first: String, val second: String, val prefix: String) {
    val message: String get() = "$first and $second both use $prefix."
}

/**
 * Which VPN a destination goes to: longest prefix over the Reaches of the VPNs that are on, with
 * the exit VPN (if any) as the default route. Null: it stays with Satmux.
 */
class VPNRouter(vpns: List<VPNProfile>, exit: String? = null) {
    data class Route(val prefix: IPv4Prefix, val vpn: String)

    /** Most specific first. */
    val routes: List<Route>

    init {
        val list = mutableListOf<Route>()
        for (vpn in vpns) {
            if (!vpn.on || vpn.id == exit) continue
            for (prefix in vpn.routedPrefixes) if (list.none { it.prefix == prefix }) list += Route(prefix, vpn.id)
        }
        if (exit != null) list += Route(IPv4Prefix(0, 0), exit)
        routes = list.withIndex().sortedWith(compareByDescending<IndexedValue<Route>> { it.value.prefix.length }.thenBy { it.index })
            .map { it.value }
    }

    fun vpn(address: Long): String? = routes.firstOrNull { it.prefix.contains(address) }?.vpn

    fun vpn(address: String): String? = IPv4Prefix.parseAddress(address)?.let { vpn(it) }

    val vpnIds: List<String> get() = routes.map { it.vpn }.distinct()

    companion object {
        /** Turning [candidate] on would give a range to two VPNs: the first such clash. */
        fun conflict(candidate: VPNProfile, among: List<VPNProfile>): VPNConflict? {
            for (other in among) {
                if (!other.on || other.id == candidate.id) continue
                for (prefix in candidate.routedPrefixes) {
                    if (prefix in other.routedPrefixes) return VPNConflict(other.name, candidate.name, prefix.toString())
                }
            }
            return null
        }
    }
}

/** Comma- or space-separated CIDRs or addresses. */
object CidrList {
    /** Null when one entry is not valid. [hosts]: plain addresses (DNS servers) instead of ranges. */
    fun parse(text: String, hosts: Boolean): List<String>? {
        val out = mutableListOf<String>()
        for (item in text.split(',', ' ', '\n').map { it.trim() }.filter { it.isNotEmpty() }) {
            if (hosts) {
                if (IPv4Prefix.parseAddress(item) == null && !item.contains(':')) return null
                out += item
            } else {
                if (!item.contains('/')) return null
                out += (IPv4Prefix.parse(item) ?: return null).toString()
            }
        }
        return out
    }
}

/**
 * The IPv4 routes of the VPN interface. Everything, or with Allow Local Network Access everything
 * but the private ranges and link-local, with the ranges a VPN reaches put back.
 */
object Routes {
    private val local = IPv4Prefix.privateRanges + listOf("169.254.0.0/16", "224.0.0.0/4")

    fun ipv4(allowLocalNetwork: Boolean, keep: List<String> = emptyList()): List<IPv4Prefix> {
        if (!allowLocalNetwork) return listOf(IPv4Prefix(0, 0))
        val out = subtract(IPv4Prefix(0, 0), local.mapNotNull { IPv4Prefix.parse(it) })
        val back = keep.mapNotNull { IPv4Prefix.parse(it) }.filter { k -> out.none { it.contains(k) } }
        return out + back
    }

    /** [whole] minus [holes], as the fewest prefixes. */
    fun subtract(whole: IPv4Prefix, holes: List<IPv4Prefix>): List<IPv4Prefix> {
        if (holes.any { it.contains(whole) }) return emptyList()
        val inside = holes.filter { whole.contains(it) }
        if (inside.isEmpty()) return listOf(whole)
        return whole.halves().flatMap { subtract(it, inside) }
    }
}
