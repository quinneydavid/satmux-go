package app.satmux

import org.json.JSONArray
import org.json.JSONObject

/**
 * This device's choice among the VPNs of the server it is connected through:
 * `POST /vpn/select` with `{"exit": "<id>" or null, "on": ["<id>", ...]}` on the tunnel gateway.
 * The server keeps it in memory, so it is sent again for every new tunnel session.
 */
data class RelayVPNSelection(val exit: String?, val on: List<String>) {
    /** `exit` is written as null rather than left out, so the server turns the exit off. */
    val body: String
        get() = "{\"exit\":" + (exit?.let { JSONObject.quote(it) } ?: "null") + ",\"on\":" + JSONArray(on).toString() + "}"

    companion object {
        /** The selection for one server's VPNs, from the exit and the ones turned off on this device. */
        fun of(vpns: List<RelayVPN>, server: String, exit: ExitChoice, off: Set<String>): RelayVPNSelection? {
            val mine = vpns.filter { it.server.equals(server, ignoreCase = true) }
            if (mine.isEmpty()) return null
            val exitId = (exit as? ExitChoice.RelayVpn)?.let { e -> mine.firstOrNull { it.key == e.key && it.exit }?.id }
            return RelayVPNSelection(exitId, mine.filter { !it.exit && it.key !in off }.map { it.id })
        }

        /** Whether an answer means the server runs VPNs; null: worth asking again (5xx, no answer). */
        fun supported(status: Int?): Boolean? = when {
            status == null -> null
            status in 200..299 -> true
            status == 404 || status == 405 || status == 501 -> false
            else -> null
        }
    }
}

/** Where the device sends DNS questions besides its usual resolver. */
data class DNSRules(val exitServers: List<String> = emptyList(), val rules: List<Rule> = emptyList()) {
    data class Rule(val domains: List<String>, val servers: List<String>)

    val isEmpty: Boolean get() = exitServers.isEmpty() && rules.isEmpty()

    /** The resolvers for a name under one of the rules' domains (the longest domain wins). */
    fun servers(name: String): List<String>? {
        val query = normalized(name)
        var best: Pair<Int, List<String>>? = null
        for (rule in rules) {
            for (domain in rule.domains.map(::normalized)) {
                if (domain.isEmpty()) continue
                if ((query == domain || query.endsWith(".$domain")) && domain.length > (best?.first ?: -1)) best = domain.length to rule.servers
            }
        }
        return best?.second
    }

    private fun normalized(n: String) = n.lowercase().trim().trim('.')
}

/**
 * `GET /vpn.json` (and the answer to `POST /vpn/select`): the VPNs this device may use on the
 * server, their state and its choice. Servers without VPNs answer 404.
 */
data class RelayVPNDocument(val vpns: List<VPN>, val exit: String?, val on: List<String>, val overlaps: List<Overlap>) {
    data class VPN(
        val id: String,
        val label: String,
        val exit: Boolean,
        val cidrs: List<String>,
        val dns: List<String>,
        val domains: List<String>,
        /** "up", "connecting" or "error". */
        val state: String,
    )

    data class Overlap(val first: String, val second: String, val cidr: String)

    val dnsRules: DNSRules
        get() = DNSRules(
            exitServers = vpns.firstOrNull { it.id == exit && it.exit }?.dns.orEmpty(),
            rules = vpns.filter { it.id in on && !it.exit && it.domains.isNotEmpty() && it.dns.isNotEmpty() }
                .map { DNSRules.Rule(it.domains, it.dns) },
        )

    /** "Office and Lab both use 198.51.100.0/24.", by label. */
    val overlapMessage: String?
        get() {
            val o = overlaps.firstOrNull() ?: return null
            fun name(id: String) = vpns.firstOrNull { it.id == id }?.label ?: id
            return VPNConflict(name(o.first), name(o.second), o.cidr).message
        }

    companion object {
        fun parse(json: String): RelayVPNDocument? = runCatching {
            val o = JSONObject(json)
            fun strings(obj: JSONObject, key: String) = obj.optJSONArray(key)?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty()
            val list = o.optJSONArray("vpns") ?: JSONArray()
            val vpns = List(list.length()) { i ->
                val v = list.getJSONObject(i)
                val id = v.getString("id")
                VPN(
                    id = id,
                    label = v.optString("label").ifEmpty { id },
                    exit = v.optBoolean("exit"),
                    cidrs = strings(v, "cidrs"),
                    dns = strings(v, "dns"),
                    domains = strings(v, "domains"),
                    state = v.optString("state").ifEmpty { "connecting" },
                )
            }
            val ov = o.optJSONArray("overlaps") ?: JSONArray()
            val overlaps = List(ov.length()) { i ->
                val v = ov.getJSONObject(i)
                Overlap(v.getString("a"), v.getString("b"), v.optString("cidr_b").ifEmpty { v.optString("cidr_a") })
            }
            RelayVPNDocument(vpns, if (o.isNull("exit")) null else o.optString("exit"), strings(o, "on"), overlaps)
        }.getOrNull()
    }
}

/** The relay's region list for this device (`regions.json` on the gateway): city and state by host. */
data class RegionsInfo(val regions: List<Region>, val locationDefault: String) {
    data class Region(val host: String, val city: String, val state: String)

    fun region(host: String) = regions.firstOrNull { it.host.equals(host, ignoreCase = true) }

    companion object {
        fun parse(json: String): RegionsInfo? = runCatching {
            val o = JSONObject(json)
            if (!o.optBoolean("available")) return null
            val list = o.optJSONArray("regions") ?: JSONArray()
            RegionsInfo(
                List(list.length()) { i ->
                    val r = list.getJSONObject(i)
                    Region(r.getString("host"), r.optString("city"), r.optString("state", "on"))
                },
                if (o.optString("default") == "home") "home" else "auto",
            )
        }.getOrNull()
    }
}
