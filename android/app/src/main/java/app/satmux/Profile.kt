package app.satmux

import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * A server the user runs besides the home relay: `srv=<name>:<port>~<pin>~<label>`, the label
 * percent-encoded. Its key is derived for its name like a region's (`kd=1`).
 */
data class OwnServer(val name: String, val port: Int, val pin: String, val label: String) {
    companion object {
        /** The raw (still percent-encoded) parameter value; null when malformed. */
        fun parse(raw: String): OwnServer? {
            val parts = raw.split("~", limit = 3)
            if (parts.size < 2) return null
            val colon = parts[0].lastIndexOf(':')
            if (colon < 0) return null
            val port = parts[0].substring(colon + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            val pin = parts[1].takeIf { isHex(it) && it.length == 64 }?.lowercase() ?: return null
            var name = parts[0].substring(0, colon)
            if (name.startsWith("[") && name.endsWith("]")) name = name.substring(1, name.length - 1)
            if (name.isEmpty()) return null
            val label = if (parts.size == 3) decode(parts[2]).trim() else ""
            return OwnServer(name, port, pin, label.ifEmpty { name })
        }
    }
}

/**
 * A VPN one of the user's servers runs: `vpn=<server>~<id>~<label>~<exit 0|1>~<cidrs>`, the parts
 * percent-encoded, the CIDRs comma-separated. A label may hold "~": the server and id are read from
 * the left, the exit flag and CIDRs from the right.
 */
data class RelayVPN(val server: String, val id: String, val label: String, val exit: Boolean, val cidrs: List<String>) {
    /** The key the app keeps for it, as in `ExitChoice.RelayVPN`. */
    val key: String get() = "$server~$id"

    /** "Reaches everything", "Reaches 198.51.100.0/24, 203.0.113.0/24". */
    val reachSummary: String
        get() = if (exit || IPv4Prefix.coversEverything(cidrs)) "Reaches everything" else "Reaches " + cidrs.joinToString(", ")

    companion object {
        fun parse(raw: String): RelayVPN? {
            val parts = raw.split("~").map { decode(it) }
            if (parts.size < 5 || parts[0].isEmpty() || parts[1].isEmpty()) return null
            val flag = parts[parts.size - 2]
            if (flag != "0" && flag != "1") return null
            val cidrs = parts.last().split(",").map { it.trim() }.filter { it.isNotEmpty() }
            val label = parts.subList(2, parts.size - 2).joinToString("~")
            return RelayVPN(
                server = parts[0],
                id = parts[1],
                label = label.ifEmpty { parts[1] },
                exit = flag == "1" || "0.0.0.0/0" in cidrs || "::/0" in cidrs,
                cidrs = cidrs,
            )
        }
    }
}

/**
 * What the app reads from a satmux:// link besides what the core reads: the user's servers
 * (`srv=`), the VPNs they run (`vpn=`), whether the regions come with a plan (`plan=1`, set only
 * by a hosted service), and what it takes to build a relay for one of the servers.
 */
data class LinkInfo(
    val host: String,
    val psk: String,
    val proto: Int,
    val altPorts: List<Int>,
    val keyDerivation: Boolean,
    val servers: List<OwnServer>,
    val relayVPNs: List<RelayVPN>,
    val plan: Boolean = false,
) {
    /** A server as the core takes a relay (JSON), with the key for that server. */
    fun relayJson(server: OwnServer): String = JSONObject()
        .put("host", server.name)
        .put("ports", JSONArray(listOf(server.port) + altPorts.filter { it != server.port }))
        .put("psk", if (keyDerivation) relayKey(psk, server.name) else psk)
        .put("pin", server.pin)
        .put("proto", proto)
        .toString()

    companion object {
        fun parse(link: String): LinkInfo? {
            val text = link.trim()
            if (!text.startsWith("satmux://", ignoreCase = true)) return null
            val rest = text.substring(9)
            val at = rest.indexOf('@')
            if (at < 0) return null
            val psk = rest.substring(0, at)
            if (!isHex(psk) || psk.length < 32) return null
            val afterAt = rest.substring(at + 1)
            val q = afterAt.indexOf('?')
            val authority = (if (q < 0) afterAt else afterAt.substring(0, q)).trimEnd('/')
            val host = if (authority.startsWith("[")) {
                authority.substring(1, authority.indexOf(']').takeIf { it > 0 } ?: return null)
            } else {
                authority.substringBefore(':')
            }.lowercase()
            if (host.isEmpty()) return null
            val servers = mutableListOf<OwnServer>()
            val vpns = mutableListOf<RelayVPN>()
            val query = mutableMapOf<String, String>()
            if (q >= 0) {
                for (item in afterAt.substring(q + 1).split("&")) {
                    if (item.isEmpty()) continue
                    val name = item.substringBefore('=')
                    val raw = item.substringAfter('=', "").replace("+", " ")
                    when (name) {
                        "srv" -> OwnServer.parse(raw)?.let { servers += it }
                        "vpn" -> RelayVPN.parse(raw)?.let { vpns += it }
                        else -> query[name] = decode(raw)
                    }
                }
            }
            return LinkInfo(
                host = host,
                psk = psk.lowercase(),
                proto = query["proto"]?.toIntOrNull() ?: 4,
                altPorts = query["alt"].orEmpty().split(",").mapNotNull { it.trim().toIntOrNull() },
                keyDerivation = query["kd"] == "1",
                servers = servers,
                relayVPNs = vpns,
                plan = query["plan"] == "1",
            )
        }

        /**
         * The key a device uses with one relay: HMAC-SHA256(device key, "satmux/relay-key|" + name),
         * the name lower-cased without a trailing dot (satmux.py `relay_key`). Hex in, hex out.
         */
        fun relayKey(deviceKeyHex: String, relayName: String): String {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(hexBytes(deviceKeyHex), "HmacSHA256"))
            val name = relayName.trim().lowercase().trimEnd('.')
            return mac.doFinal(("satmux/relay-key|$name").toByteArray()).joinToString("") { "%02x".format(it) }
        }
    }
}

/**
 * Everything the app knows about the link: the core's relays (the home relay first, then the
 * Satmux regions), the user's servers and their VPNs.
 */
data class Profile(
    val name: String,
    val host: String,
    /** The home relay (JSON as the core takes it). */
    val home: String,
    /** The Satmux regions: (host, relay JSON). */
    val regions: List<Pair<String, String>>,
    val servers: List<OwnServer>,
    val serverRelays: Map<String, String>,
    val relayVPNs: List<RelayVPN>,
    /** The Satmux regions come with a plan (`plan=1`). */
    val plan: Boolean = false,
) {
    /** The footer under the Satmux regions: only when they come with a plan. */
    val regionsFooter: String? get() = if (plan) "Included with your plan." else null

    /** The relay JSON for a host: the home relay, a region or one of the user's servers. */
    fun relay(host: String): String? = when {
        host.equals(this.host, ignoreCase = true) -> home
        else -> regions.firstOrNull { it.first.equals(host, ignoreCase = true) }?.second
            ?: serverRelays.entries.firstOrNull { it.key.equals(host, ignoreCase = true) }?.value
    }

    /** Every relay: home, regions, then the user's servers. */
    val allRelays: List<Pair<String, String>>
        get() = listOf(host to home) + regions + servers.mapNotNull { s -> serverRelays[s.name]?.let { s.name to it } }

    /** The label of the server that runs a VPN ("Home" for the home relay). */
    fun serverLabel(server: String): String =
        if (server.equals(host, ignoreCase = true)) "Home" else servers.firstOrNull { it.name.equals(server, true) }?.label ?: server

    companion object {
        fun of(core: ProfileInfo, link: LinkInfo?): Profile {
            val servers = link?.servers.orEmpty().filter { s ->
                !s.name.equals(core.host, true) && core.relays.none { JSONObject(it).optString("host").equals(s.name, true) }
            }
            return Profile(
                name = core.name,
                host = core.host,
                home = core.relays.first(),
                regions = core.relays.drop(1).map { JSONObject(it).getString("host") to it },
                servers = servers,
                serverRelays = servers.associate { it.name to link!!.relayJson(it) },
                relayVPNs = link?.relayVPNs.orEmpty(),
                plan = link?.plan ?: false,
            )
        }
    }
}

private fun decode(s: String): String = runCatching { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") }.getOrDefault(s)

private fun isHex(s: String) = s.isNotEmpty() && s.length % 2 == 0 && s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

private fun hexBytes(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
