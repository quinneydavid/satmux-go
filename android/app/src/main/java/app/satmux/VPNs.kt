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
    val mtu: Int = 1280,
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

    /** This device's IPv4 address in the VPN ("192.0.2.2"); the server only accepts packets from it. */
    val ownAddress: String? get() = addresses.map { it.substringBefore('/').trim() }.firstOrNull { IPv4Prefix.parseAddress(it) != null }

    /** The IPv4 addresses with their prefix length ("192.0.2.2" to 32). */
    val ipv4Addresses: List<Pair<String, Int>>
        get() = addresses.mapNotNull { a ->
            val host = a.substringBefore('/').trim()
            if (IPv4Prefix.parseAddress(host) == null) return@mapNotNull null
            host to (a.substringAfter('/', "32").trim().toIntOrNull()?.takeIf { it in 0..32 } ?: 32)
        }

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
            var mtu = 1280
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
                    section == "interface" && key == "mtu" -> mtu = value.toIntOrNull()?.takeIf { it in 576..9000 } ?: mtu
                    section == "peer" && key == "publickey" -> hasPeer = hasPeer || value.isNotEmpty()
                    section == "peer" && key == "endpoint" -> endpoint = endpoint ?: value
                    section == "peer" && key == "allowedips" -> allowed += list(value)
                }
            }
            if (!hasKey || !hasPeer) return null
            return WireGuardConfig(addresses, dns, allowed, endpoint, amnezia, mtu)
        }

        /**
         * The config as it runs: AllowedIPs (every peer) and DNS replaced when given, the rest
         * (keys, endpoint, AmneziaWG fields) as it was.
         */
        fun rewriting(text: String, allowedIPs: List<String>?, dns: List<String>?): String {
            val out = mutableListOf<String>()
            var section = ""
            for (line in text.lines()) {
                val trimmed = line.trim()
                if (trimmed.startsWith("[")) {
                    section = trimmed.trim('[', ']', ' ').lowercase()
                    out += line
                    if (section == "interface" && !dns.isNullOrEmpty()) out += "DNS = " + dns.joinToString(", ")
                    if (section == "peer" && allowedIPs != null) out += "AllowedIPs = " + allowedIPs.joinToString(", ")
                    continue
                }
                val key = trimmed.substringBefore('=').trim().lowercase()
                if (section == "interface" && key == "dns" && dns != null) continue
                if (section == "peer" && key == "allowedips" && allowedIPs != null) continue
                out += line
            }
            return out.joinToString("\n")
        }

        fun looksLikeConfig(text: String) =
            text.contains("[Interface]") && text.contains("[Peer]") && text.contains("PrivateKey", ignoreCase = true)

        private fun list(value: String) = value.split(",").map { it.trim() }.filter { it.isNotEmpty() }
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

    /** The resolvers among [dns] (the rest are its domains). */
    val dnsServers: List<String> get() = dns.filter { !CidrList.isDomain(it) }

    /** Names under these go to its resolvers ("corp.example" in DNS, as wg-quick reads it). */
    val domains: List<String> get() = dns.filter { CidrList.isDomain(it) }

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
    /**
     * Null when one entry is not valid. [hosts]: DNS servers and search domains (as wg-quick's
     * DNS line) instead of ranges.
     */
    fun parse(text: String, hosts: Boolean): List<String>? {
        val out = mutableListOf<String>()
        for (item in text.split(',', ' ', '\n').map { it.trim() }.filter { it.isNotEmpty() }) {
            if (hosts) {
                if (IPv4Prefix.parseAddress(item) == null && !item.contains(':') && !isDomain(item)) return null
                out += if (isDomain(item)) item.lowercase().trimEnd('.') else item
            } else {
                if (!item.contains('/')) return null
                out += (IPv4Prefix.parse(item) ?: return null).toString()
            }
        }
        return out
    }

    /** "corp.example": letters, digits and hyphens, not an address. */
    fun isDomain(item: String): Boolean {
        val labels = item.trim().trimEnd('.').split('.')
        if (labels.any { it.isEmpty() || it.length > 63 || it.startsWith('-') || it.endsWith('-') }) return false
        if (labels.all { l -> l.all { it.isDigit() } }) return false
        return labels.all { l -> l.all { it.isLetterOrDigit() && it.code < 128 || it == '-' } }
    }
}

/**
 * The VPNs on this device that run next to Satmux, as the core takes them: each carries what it
 * reaches (the exit VPN everything), with its config rewritten to that. Also the resolvers the
 * VPN interface uses and which names go to which VPN's resolvers.
 */
class DeviceVPNPlan(val entries: List<Entry>, val exitId: String?) {
    data class Entry(val profile: VPNProfile, val config: String, val routes: List<String>, val own: String?)

    val isEmpty: Boolean get() = entries.isEmpty()

    private val router = VPNRouter(entries.map { it.profile }, exitId)

    /** The core's plan: Satmux's tunnel address and the VPNs. */
    fun json(address: String, prefix: Int): String = JSONObject()
        .put("address", address)
        .put("prefix", prefix)
        .put(
            "vpns",
            JSONArray(
                entries.map { e ->
                    JSONObject().put("id", e.profile.id).put("name", e.profile.name).put("config", e.config)
                        .put("routes", JSONArray(e.routes)).put("own", e.own ?: JSONObject.NULL)
                },
            ),
        )
        .toString()

    /** The exit VPN's resolvers, else those of the other VPNs that fall inside what they reach (a home resolver). */
    val dnsServers: List<String>
        get() {
            entries.firstOrNull { it.profile.id == exitId }?.let { exit ->
                return exit.profile.dnsServers.filter { IPv4Prefix.parseAddress(it) != null }
            }
            return entries.flatMap { e -> e.profile.dnsServers.filter { router.vpn(it) == e.profile.id } }.distinct()
        }

    /** Names under a VPN's domains go to its resolvers. */
    val dnsRules: List<DNSRules.Rule>
        get() = entries.mapNotNull { e ->
            val servers = e.profile.dnsServers.filter { IPv4Prefix.parseAddress(it) != null }
            if (e.profile.domains.isEmpty() || servers.isEmpty()) null else DNSRules.Rule(e.profile.domains, servers)
        }

    /** The ranges the VPNs (not the exit) carry: kept on the VPN interface with Allow Local Network Access. */
    val keep: List<String> get() = entries.filter { it.profile.id != exitId }.flatMap { it.routes }

    companion object {
        /** From the VPNs (in the app's order), their configs by id and the exit. VPNs without a config are left out. */
        fun of(vpns: List<VPNProfile>, config: (String) -> String?, exit: ExitChoice): DeviceVPNPlan {
            val configs = vpns.associate { it.id to config(it.id) }
            val usable = vpns.filter { configs[it.id] != null }
            val exitId = (exit as? ExitChoice.Vpn)?.id?.takeIf { id -> usable.any { it.id == id } }
            val running = VPNRouter(usable, exitId).vpnIds.toSet()
            val entries = usable.filter { it.id in running }.map { vpn ->
                val text = configs[vpn.id]!!
                val routes = if (vpn.id == exitId) listOf("0.0.0.0/0") else vpn.routedPrefixes.map { it.toString() }
                Entry(vpn, WireGuardConfig.rewriting(text, routes, vpn.dnsServers.ifEmpty { null }), routes, WireGuardConfig.parse(text)?.ownAddress)
            }
            return DeviceVPNPlan(entries, exitId)
        }

        /** The core's DNS rules: the resolvers the system asks, and the rules (server VPNs' and these). */
        fun dnsJson(resolvers: List<String>, rules: List<DNSRules.Rule>): String = JSONObject()
            .put("resolvers", JSONArray(resolvers))
            .put("rules", JSONArray(rules.map { JSONObject().put("domains", JSONArray(it.domains)).put("servers", JSONArray(it.servers)) }))
            .toString()

        /** The core's state for a VPN as its row shows it. */
        fun statusText(state: String?): String? = when (state) {
            "up", "carried" -> "Connected"
            "connecting" -> "Connecting…"
            "error" -> "Not Reachable"
            else -> null
        }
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

/** VPN names: Add VPN's suggestion, and the rule that a VPN is never named like an exit or another VPN. */
object VPNNaming {
    const val MAX = 40

    /**
     * The file's name without its extension, else the server's first label ("office.example.com" is
     * Office), or its domain's when the first looks random ("k7xq2m9p4v.d.firewalla.example" is
     * Firewalla). Never Home.
     */
    fun suggestedName(server: String?, fileName: String? = null): String {
        var name = ""
        if (fileName != null) {
            val base = fileName.replace('\\', '/').substringAfterLast('/')
            val dot = base.lastIndexOf('.')
            val stem = if (dot > 0 && base.length - dot <= 6) base.substring(0, dot) else base
            name = words(stem).joinToString(" ")
        }
        val host = server?.trim()?.trim('.').orEmpty()
        if (name.isEmpty() && host.isNotEmpty() && IPv4Prefix.parseAddress(host) == null && !host.contains(':')) {
            val labels = host.split('.').filter { it.isNotEmpty() }
            var first = labels.firstOrNull().orEmpty()
            val random = first.length > 8 || (first.any { it.isDigit() } && first.any { it.isLetter() })
            if (random && labels.size >= 3) first = labels[labels.size - 2]
            name = words(first).joinToString(" ") { if (it.equals("vpn", true)) "VPN" else it.replaceFirstChar { c -> c.uppercase() } }
        }
        name = name.take(MAX).ifEmpty { "VPN" }
        return if (name.equals("home", ignoreCase = true)) "Home VPN" else name
    }

    /** True when [name] equals one of [taken], in any case. */
    fun isTaken(name: String, taken: Collection<String>): Boolean = taken.any { it.trim().equals(name.trim(), ignoreCase = true) }

    /** [name], or "<name> VPN", "<name> VPN 2"... when it is taken. */
    fun free(name: String, taken: Collection<String>): String {
        if (!isTaken(name, taken)) return name
        val base = if (name.lowercase().endsWith(" vpn")) name else name.take(MAX - 4) + " VPN"
        var out = base
        var n = 2
        while (isTaken(out, taken)) {
            out = base.take(MAX - 1 - n.toString().length) + " $n"
            n++
        }
        return out
    }

    /** Once, on load: a VPN named like an exit or an earlier VPN becomes "<name> VPN". Null when no name changes. */
    fun renamingClashes(vpns: List<VPNProfile>, exitNames: List<String>): List<VPNProfile>? {
        val taken = exitNames.toMutableList()
        val out = vpns.map { vpn -> vpn.copy(name = free(vpn.name, taken)).also { taken += it.name } }
        return if (out == vpns) null else out
    }

    private fun words(text: String) = text.split('-', '_', ' ').filter { it.isNotEmpty() }
}

/** One row of Your VPNs on Home: a VPN that reaches only some addresses, with its switch. */
data class YourVPNRow(
    /** The VPN's id, or a server VPN's key. */
    val id: String,
    val server: Boolean,
    val name: String,
    /** "192.0.2.0/24", "Connecting…", "Not Reachable". */
    val detail: String,
    val tone: Tone,
    val on: Boolean,
    /** False when its server doesn't run VPNs. */
    val enabled: Boolean = true,
) {
    enum class Tone { PRIMARY, SECONDARY, ALERT }
}

object YourVPNs {
    private enum class State { UP, CONNECTING, FAILED }

    /**
     * Device VPNs first, then server VPNs. Left out: VPNs that carry everything (exits) and the one
     * chosen as the exit. [deviceStates]: the core's by id ("up", "carried", "connecting", "error");
     * [serverStates]: the server's by key ("up", "connecting", "error").
     */
    fun rows(
        vpns: List<VPNProfile>,
        relayVPNs: List<RelayVPN>,
        exit: ExitChoice,
        connected: Boolean,
        relayVPNsOff: Set<String>,
        deviceStates: Map<String, String> = emptyMap(),
        serverStates: Map<String, String> = emptyMap(),
        serverSupport: Map<String, Boolean> = emptyMap(),
    ): List<YourVPNRow> {
        val mine = vpns.filter { !it.reachesEverything && exit != ExitChoice.Vpn(it.id) }.map { vpn ->
            val state = deviceStates[vpn.id]?.let { deviceState(it) }
            val (detail, tone) = line(vpn.reaches.joinToString(", "), vpn.on, connected, state)
            YourVPNRow(vpn.id, false, vpn.name, detail, tone, vpn.on)
        }
        val theirs = relayVPNs.filter { !it.exit && !IPv4Prefix.coversEverything(it.cidrs) }.map { vpn ->
            val on = vpn.key !in relayVPNsOff
            val supported = serverSupport[vpn.server.lowercase()] != false
            val state = serverStates[vpn.key]?.let { serverState(it) }
            val (detail, tone) = line(vpn.cidrs.joinToString(", "), on, connected && supported, state)
            YourVPNRow(vpn.key, true, vpn.label, detail, tone, on, supported)
        }
        return mine + theirs
    }

    private fun deviceState(raw: String) = when (raw) {
        "up", "carried" -> State.UP
        "error" -> State.FAILED
        else -> State.CONNECTING
    }

    private fun serverState(raw: String) = when (raw) {
        "up" -> State.UP
        "error" -> State.FAILED
        else -> State.CONNECTING
    }

    /** On while Satmux is connected: its addresses once up, else Connecting… or Not Reachable. Otherwise its addresses, dimmed. */
    private fun line(addresses: String, on: Boolean, connected: Boolean, state: State?): Pair<String, YourVPNRow.Tone> = when {
        !on || !connected -> addresses to YourVPNRow.Tone.SECONDARY
        state == State.UP -> addresses to YourVPNRow.Tone.PRIMARY
        state == State.FAILED -> "Not Reachable" to YourVPNRow.Tone.ALERT
        else -> "Connecting…" to YourVPNRow.Tone.SECONDARY
    }
}
